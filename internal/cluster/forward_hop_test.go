package cluster

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/controlplane"
)

// hopCase is one inbound request to forward: the headers the client sent
// (Connection among them), and what the peer must see.
type hopCase struct {
	name string
	// conn is the client's Connection header.
	conn string
	// in are more inbound headers, set as the client or the edge set them.
	in map[string]string
	// local marks the call as a local tool's (the edge speaks for it): the
	// SSH gateway's bridged session, the call such a token takes to
	// another node (#2406).
	local bool
	want  map[string]string
}

// hopCases are the forwards every peer proxy must send whole, whatever the
// client's Connection header names: a proxy removes the headers it names,
// and the forward's own markers are set after that, so the peer always sees
// them. The client can still remove its own credential, and the peer then
// has an unauthenticated call (pkg/api answers 401).
var hopCases = []hopCase{
	{name: "a plain forward",
		want: map[string]string{"Authorization": "Bearer avm_payments", HeaderForwarded: "1", HeaderTeam: "payments", PeerNodeIDHeader: "edge-1", "X-Forwarded-For": "192.0.2.7"}},
	{name: "Connection names the credential and the marker", conn: "Authorization, X-Cluster-Forwarded",
		want: map[string]string{"Authorization": "", HeaderForwarded: "1", HeaderTeam: "payments", PeerNodeIDHeader: "edge-1"}},
	{name: "Connection names the marker in another case", conn: "x-cluster-forwarded",
		want: map[string]string{"Authorization": "Bearer avm_payments", HeaderForwarded: "1"}},
	{name: "Connection names the team and the peer id", conn: HeaderTeam + ", " + PeerNodeIDHeader,
		want: map[string]string{HeaderTeam: "payments", PeerNodeIDHeader: "edge-1"}},
	{name: "Connection names the create target pair the edge set", conn: "X-Cluster-Create-Target, X-Cluster-Create-ID",
		in:   map[string]string{"X-Cluster-Create-Target": "owner-1", "X-Cluster-Create-ID": "sb-1"},
		want: map[string]string{"X-Cluster-Create-Target": "owner-1", "X-Cluster-Create-ID": "sb-1", HeaderForwarded: "1"}},
	{name: "Connection names the caller marker of a local tool's call", conn: "Authorization, " + HeaderCaller, local: true,
		want: map[string]string{HeaderCaller: CallerNode, HeaderForwarded: "1", "Authorization": ""}},
	// The forwarded-for headers go on as a Director-mode proxy sent them.
	{name: "a proxy's forwarded-for headers",
		in:   map[string]string{"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Host": "api.example.com", "X-Forwarded-Proto": "https", "Forwarded": "for=203.0.113.9"},
		want: map[string]string{"X-Forwarded-For": "203.0.113.9, 192.0.2.7", "X-Forwarded-Host": "api.example.com", "X-Forwarded-Proto": "https", "Forwarded": "for=203.0.113.9"}},
	{name: "forwarded-for headers the client named in Connection", conn: "X-Forwarded-For, X-Forwarded-Host",
		in:   map[string]string{"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Host": "api.example.com", "X-Forwarded-Proto": "https"},
		want: map[string]string{"X-Forwarded-For": "192.0.2.7", "X-Forwarded-Host": "", "X-Forwarded-Proto": "https"}},
}

// newHopRequest is c's inbound request, as the edge's handler forwards it.
func newHopRequest(t *testing.T, c hopCase) *http.Request {
	t.Helper()
	path := "/v1/sandboxes"
	if c.local {
		path = "/v1/sandboxes/sb-1/sessions"
	}
	in := httptest.NewRequest(http.MethodPost, path+"?path=/a;b&x=1", strings.NewReader(`{"image":"alpine"}`))
	in.RemoteAddr = "192.0.2.7:40000"
	in.Header.Set("Authorization", "Bearer avm_payments")
	for k, v := range c.in {
		in.Header.Set(k, v)
	}
	if c.conn != "" {
		in.Header.Set("Connection", c.conn)
	}
	access := teamToken("payments")
	ctx := controlplane.ContextWithAccess(in.Context(), access)
	if c.local {
		ctx = auditlog.ContextWithSSHGatewayCall(ContextWithLocalCaller(ctx), auditlog.SSHGatewayCall{SandboxID: "sb-1"})
	}
	return in.WithContext(ctx)
}

// checkHop compares what the peer saw with c.want, and the query, which
// goes on as the client sent it.
func checkHop(t *testing.T, via string, c hopCase, got *http.Request) {
	t.Helper()
	for name, want := range c.want {
		if v := got.Header.Get(name); v != want {
			t.Errorf("%s, %s: peer saw %s = %q, want %q", via, c.name, name, v, want)
		}
	}
	if got.URL.RawQuery != "path=/a;b&x=1" {
		t.Errorf("%s, %s: peer saw query %q", via, c.name, got.URL.RawQuery)
	}
	if b, _ := io.ReadAll(got.Body); string(b) != `{"image":"alpine"}` {
		t.Errorf("%s, %s: peer saw body %q", via, c.name, b)
	}
}

// Every peer proxy: ForwardHTTP on a server, NewPeerForwarder, and a
// worker's ForwardHTTP.
func TestForwardKeepsItsMarkersWhateverConnectionNames(t *testing.T) {
	seen := make(chan *http.Request, 1)
	srv, client := newNodeBoundForwardServer(t, "edge-1", "owner-1", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		seen <- r
		w.WriteHeader(http.StatusNoContent)
	}))
	c := newForwardingCluster(t, client.Transport)
	c.nodeID = "edge-1"
	agent := &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), nodeID: "edge-1", mtlsProxies: newProxyCache(nil),
		internalClient: client, cfg: config.Config{}}
	forwards := map[string]func(Endpoint, http.ResponseWriter, *http.Request){
		"Cluster.ForwardHTTP": c.ForwardHTTP,
		"NewPeerForwarder":    NewPeerForwarder("edge-1", func(string) *http.Client { return client }),
		"Agent.ForwardHTTP":   agent.ForwardHTTP,
	}
	for via, forward := range forwards {
		for _, tc := range hopCases {
			rr := httptest.NewRecorder()
			forward(Endpoint{NodeID: "owner-1", InternalURL: srv.URL}, rr, newHopRequest(t, tc))
			if rr.Code != http.StatusNoContent {
				t.Fatalf("%s, %s: forward = %d %s", via, tc.name, rr.Code, rr.Body.String())
			}
			checkHop(t, via, tc, <-seen)
		}
	}
}

// A worker's token write goes to a server through the same proxy, so its
// marker stays too.
func TestForwardToServerKeepsItsMarker(t *testing.T) {
	ca, base := tokenForwardCA(t)
	seen := make(chan *http.Request, 1)
	srvURL := tokenForwardServer(t, ca, "srv-a", JoinRoleServer, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		seen <- r
		w.WriteHeader(http.StatusCreated)
	})).URL
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "srv-a", InternalURL: srvURL, Alive: true, Role: config.NodeRoleServer})
	agent := &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), nodeID: "edge-1", internalClient: base,
		gossip: &gossipNode{memberIndex: index}}
	for _, tc := range hopCases {
		rr := httptest.NewRecorder()
		agent.ForwardToServer(rr, newHopRequest(t, tc))
		if rr.Code != http.StatusCreated {
			t.Fatalf("%s: forward = %d %s", tc.name, rr.Code, rr.Body.String())
		}
		checkHop(t, "ForwardToServer", tc, <-seen)
	}
}

func TestNamedInConnection(t *testing.T) {
	for _, tc := range []struct {
		conn []string
		name string
		want bool
	}{
		{nil, "X-Forwarded-For", false},
		{[]string{"keep-alive"}, "X-Forwarded-For", false},
		{[]string{"keep-alive, X-Forwarded-For"}, "X-Forwarded-For", true},
		{[]string{"close", " x-forwarded-for "}, "X-Forwarded-For", true},
		{[]string{"X-Forwarded-Forx"}, "X-Forwarded-For", false},
	} {
		h := http.Header{}
		for _, v := range tc.conn {
			h.Add("Connection", v)
		}
		if got := namedInConnection(h, tc.name); got != tc.want {
			t.Errorf("namedInConnection(%q, %s) = %v, want %v", tc.conn, tc.name, got, tc.want)
		}
	}
}
