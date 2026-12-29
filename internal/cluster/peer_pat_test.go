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

	"github.com/aerol-ai/microvm/pkg/controlplane"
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
		// The dial hook lower-cases the host, so an upper-case link URL
		// goes over the link too (#1946 item 2).
		{"https://" + strings.ToUpper(linkHostFor("w-1")) + ":443/internal/x", "operator-pat", ""},
		{"http://" + strings.ToUpper(linkHostFor("w-1")) + "/internal/x", "operator-pat", ""},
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

// TestForwardToALinkNodeCarriesNoPAT: the reverse proxy every forward uses
// (ForwardHTTP) copies the caller's headers. For an operator or node
// caller, a forward to a link address drops the PAT, in all three places
// a credential rides, and says this node speaks for the call (BYOC M1
// review r3, N2). The third place is a browser WebSocket's bearer after
// the sandbox.bearer subprotocol (#1946 item 1); the marker stays, so the
// upgrade still negotiates. A host in upper case is a link address too
// (#1946 item 2).
func TestForwardToALinkNodeCarriesNoPAT(t *testing.T) {
	type seen struct{ auth, apiKey, caller, proto string }
	got := make(chan seen, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Header.Get("Authorization"), r.Header.Get("X-API-KEY"), r.Header.Get(HeaderCaller),
			strings.Join(r.Header.Values("Sec-WebSocket-Protocol"), "|")}
	}))
	defer srv.Close()
	rt := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	user := controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalToken, ID: "tok-1"}}
	for _, tc := range []struct {
		name   string
		base   string
		access controlplane.Access
		want   seen
	}{
		{"operator to a link node", "http://" + linkHostFor("w-1") + ":443", controlplane.OperatorAccess(), seen{caller: CallerNode, proto: "sandbox.bearer"}},
		{"node to a link node", "http://" + linkHostFor("w-1") + ":443", controlplane.NodeAccess("orch-2", "server"), seen{caller: CallerNode, proto: "sandbox.bearer"}},
		{"operator to an upper-case link host", "http://" + strings.ToUpper(linkHostFor("w-1")) + ":443", controlplane.OperatorAccess(), seen{caller: CallerNode, proto: "sandbox.bearer"}},
		{"operator to a flat node", "http://10.0.0.7:7002", controlplane.OperatorAccess(), seen{auth: "Bearer cell-pat", apiKey: "cell-pat", proto: "sandbox.bearer, cell-pat"}},
		{"customer token to a link node", "http://" + linkHostFor("w-1") + ":443", user, seen{auth: "Bearer cell-pat", apiKey: "cell-pat", proto: "sandbox.bearer, cell-pat"}},
	} {
		rp, err := newPeerReverseProxy(tc.base, rt, nil)
		if err != nil {
			t.Fatal(err)
		}
		in := httptest.NewRequest(http.MethodGet, "/v1/cluster/sandboxes/sb-1/secret-holders", nil)
		in.Header.Set("Authorization", "Bearer cell-pat")
		in.Header.Set("X-API-KEY", "cell-pat")
		in.Header.Set("Sec-WebSocket-Protocol", "sandbox.bearer, cell-pat")
		in.Header.Set(HeaderCaller, "forged")
		in = in.WithContext(controlplane.ContextWithAccess(in.Context(), tc.access))
		rp.ServeHTTP(httptest.NewRecorder(), in)
		if s := <-got; s != tc.want {
			t.Errorf("%s: peer saw %+v, want %+v", tc.name, s, tc.want)
		}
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
