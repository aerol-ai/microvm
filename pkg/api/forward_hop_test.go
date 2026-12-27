package api

import (
	"bufio"
	"context"
	"encoding/json"
	"expvar"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/api/clustercreate"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// hopTarget is a cluster server whose internal listener a forward from
// server edge-1 reaches: as the internal listener does, it marks each
// request as from live peer edge-1, with edge-1's server certificate.
func hopTarget(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	cfg := config.Config{EnableCluster: true, IdentityEnabled: true}
	// A server key: the E2B create digests its request before it places it.
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	svc := service.New(cfg, discardLogger(), storeWith(t, "hop"), nil, nil, nil, cipher, nil, nil)
	svc.AttachCluster(&peerSideCluster{Noop: cluster.NewNoop("owner-1", "http://owner-1", ""), edge: "edge-1"})
	srv := NewServer(discardLogger(), svc, nil, nil, cfg, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, stubTokens()))
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = peerTLSRole("edge-1", controlplane.NodeRoleServer)
		srv.Handler().ServeHTTP(w, r.WithContext(cluster.ContextWithInternalPeer(r.Context(), "edge-1")))
	}))
	t.Cleanup(ts.Close)
	return srv, ts
}

// hopRoute is one forwarded call: what an edge sends on to another node.
type hopRoute struct {
	name, method, path, body string
	// header is what the edge set on the call before it forwarded it.
	header map[string]string
}

// createTarget is the pair an edge sets on a create it placed elsewhere.
var createTarget = map[string]string{clustercreate.HeaderTarget: "owner-1", clustercreate.HeaderID: "sb-hop"}

// hopRoutes are the calls of every forward path: creates (v1 and the three
// facades) to the node they were placed on, calls on a sandbox to its owner,
// cluster calls to the leader, token writes to a server, and artifact calls
// to the node that holds the artifact.
var hopRoutes = []hopRoute{
	{"a create", http.MethodPost, "/v1/sandboxes", `{"image":"alpine","mounts":[{"type":"nfs","source":"10.0.0.5:/exports","target":"/mnt/x"}]}`, createTarget},
	{"a Daytona create", http.MethodPost, "/daytona/sandbox", `{}`, createTarget},
	{"an E2B create", http.MethodPost, "/e2b/sandboxes", `{"templateID":"base"}`, createTarget},
	{"a Runloop create", http.MethodPost, "/runloop/v1/devboxes", `{}`, createTarget},
	{"a read of a sandbox", http.MethodGet, "/v1/sandboxes/sb-1", "", nil},
	{"a delete of a sandbox", http.MethodDelete, "/v1/sandboxes/sb-1", "", nil},
	{"a custom domain attach", http.MethodPost, "/v1/sandboxes/sb-1/custom-domains", `{"hostname":"app.example.com"}`, nil},
	{"a node delete at the leader", http.MethodDelete, "/v1/cluster/nodes/s-3", "", nil},
	{"a token write at a server", http.MethodPost, "/v1/tokens", `{"name":"ci"}`, nil},
	{"a template create", http.MethodPost, "/v1/templates", `{}`, map[string]string{"X-Cluster-Template-Forwarded": "1"}},
	{"a JS bundle delete", http.MethodDelete, "/v1/js-bundles/x", "", map[string]string{"X-Cluster-JSBundle-Forwarded": "1"}},
	{"a snapshot by name", http.MethodGet, "/daytona/snapshots/demo", "", nil},
	{"a Runloop disk snapshot", http.MethodPost, "/runloop/v1/devboxes/disk_snapshots/snp-1/delete", "", nil},
}

// sendThroughPeerProxy forwards rt from edge-1 to target through the real
// peer proxy (cluster.NewPeerForwarder), as the edge's handler does: the
// caller authenticated as access, with its bearer, and conn as the client's
// Connection header.
func sendThroughPeerProxy(t *testing.T, target *httptest.Server, rt hopRoute, bearer string, access controlplane.Access, conn string) *httptest.ResponseRecorder {
	t.Helper()
	in := httptest.NewRequest(rt.method, rt.path, strings.NewReader(rt.body))
	in.RemoteAddr = "192.0.2.7:40000"
	if rt.body != "" {
		in.Header.Set("Content-Type", "application/json")
	}
	in.Header.Set("Authorization", "Bearer "+bearer)
	for k, v := range rt.header {
		in.Header.Set(k, v)
	}
	if conn != "" {
		in.Header.Set("Connection", conn)
	}
	in = in.WithContext(controlplane.ContextWithAccess(in.Context(), access))
	forward := cluster.NewPeerForwarder("edge-1", func(string) *http.Client { return target.Client() })
	rec := httptest.NewRecorder()
	forward(cluster.Endpoint{NodeID: "owner-1", InternalURL: target.URL}, rec, in)
	return rec
}

// A client that names its credential and the forward marker in Connection
// asks each hop to drop both. Through the real peer proxy the marker stays,
// so the peer has a forward with no credential and answers 401 on every
// forward path: it never runs the call as the edge node.
func TestForwardWithoutItsCredentialIsUnauthenticated(t *testing.T) {
	_, target := hopTarget(t)
	// Control: the target serves a call from edge-1's certificate alone as
	// the edge node, so a 401 below is the forward's doing. A node reaches
	// whoami only on a forward it speaks for (#2015), so the control is one.
	ctl, err := http.NewRequest(http.MethodGet, target.URL+"/v1/whoami", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctl.Header.Set(cluster.HeaderForwarded, "1")
	ctl.Header.Set(cluster.HeaderCaller, cluster.CallerNode)
	resp, err := target.Client().Do(ctl)
	if err != nil {
		t.Fatal(err)
	}
	var self models.WhoAmI
	if err := json.NewDecoder(resp.Body).Decode(&self); err != nil || resp.StatusCode != http.StatusOK || self.Principal.Kind != string(controlplane.PrincipalNode) {
		t.Fatalf("control: a certificate-only call got %d %+v, want the node", resp.StatusCode, self)
	}
	_ = resp.Body.Close()
	runner := tokenAccess("payments", controlplane.RoleRunner)
	sandboxToken := controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalSandboxToken, ID: "sbt_1"},
		SandboxToken: &sandboxtoken.Claims{SandboxID: "sb-1"}}
	conn := "Authorization, X-Cluster-Forwarded, " + cluster.PeerNodeIDHeader + ", " + cluster.HeaderTeam
	for _, rt := range hopRoutes {
		if rec := sendThroughPeerProxy(t, target, rt, "avm_payments", runner, conn); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s, want 401", rt.name, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	// A sandbox token's call on its own sandbox: the owner checks the token
	// (revocation included) or answers 401, never takes the edge's place.
	for _, rt := range []hopRoute{
		{"a sandbox token's read", http.MethodGet, "/v1/sandboxes/sb-1", "", nil},
		{"a sandbox token's sessions", http.MethodGet, "/v1/sandboxes/sb-1/sessions", "", nil},
	} {
		if rec := sendThroughPeerProxy(t, target, rt, "avm_sbx_revoked", sandboxToken, conn); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s, want 401", rt.name, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}

// Naming only the marker or the team leaves the credential: the peer runs
// the call as the caller, on the caller's team.
func TestForwardKeepsTheCallerThroughConnection(t *testing.T) {
	_, target := hopTarget(t)
	who := hopRoute{"whoami", http.MethodGet, "/v1/whoami", "", nil}
	for _, conn := range []string{"", "X-Cluster-Forwarded", "x-cluster-forwarded, " + cluster.HeaderTeam + ", " + cluster.HeaderCaller} {
		rec := sendThroughPeerProxy(t, target, who, "avm_payments", tokenAccess("payments", controlplane.RoleRunner), conn)
		var got models.WhoAmI
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
			t.Fatalf("Connection %q: %d %s", conn, rec.Code, rec.Body.String())
		}
		if got.Principal.Kind != string(controlplane.PrincipalToken) || got.Team != "payments" {
			t.Errorf("Connection %q: the peer saw %+v, want the runner on payments", conn, got)
		}
	}
}

// connectionGuardRefusals reads aerolvm_api_connection_header_refused_total.
func connectionGuardRefusals() int64 {
	v, _ := expvar.Get("aerolvm_api_connection_header_refused_total").(*expvar.Int)
	return v.Value()
}

// Every listener refuses a Connection header that names a credential or an
// AerolVM header, before any handler: the API port, the public socket, the
// port that is remote-only, and the internal listener (the same handler).
// Hop-by-hop names no client needs to keep go on.
func TestConnectionHeaderGuard(t *testing.T) {
	srv := patFreeServer(t, config.PATScopeAny)
	handlers := map[string]http.Handler{"api": srv.Handler(), "public socket": srv.PublicHandler(), "remote only": srv.RemoteHandler()}
	refused := []string{"Authorization", "authorization", "keep-alive, X-API-KEY", "Cookie", "Sec-WebSocket-Protocol",
		"X-Cluster-Forwarded", "x-cluster-peer-node-id", "X-Cluster-Create-Target", "X-AerolVM-Team", "X-AerolVM-Client-IP", "X-Aerol-Ssh-Gateway"}
	kept := []string{"", "keep-alive", "close", "Upgrade", "Keep-Alive, TE", "X-Forwarded-For", "X-Clusterish"}
	for name, h := range handlers {
		for _, conn := range refused {
			before := connectionGuardRefusals()
			req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
			req.RemoteAddr = "127.0.0.1:5555"
			req.Header.Set("Authorization", "Bearer "+operatorPAT)
			req.Header.Set("Connection", conn)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Connection header may not name") {
				t.Errorf("%s, Connection %q: %d %s, want 400", name, conn, rec.Code, rec.Body.String())
			}
			if connectionGuardRefusals()-before != 1 {
				t.Errorf("%s, Connection %q: refusal not counted", name, conn)
			}
		}
		for _, conn := range kept {
			before := connectionGuardRefusals()
			req := httptest.NewRequest(http.MethodGet, "/v1/whoami", nil)
			req.RemoteAddr = "127.0.0.1:5555"
			req.Header.Set("Authorization", "Bearer "+operatorPAT)
			if conn != "" {
				req.Header.Set("Connection", conn)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code == http.StatusBadRequest || connectionGuardRefusals() != before {
				t.Errorf("%s, Connection %q: %d %s, want it served", name, conn, rec.Code, rec.Body.String())
			}
		}
	}
}

// The guard sees the header a raw HTTP/1.1 client sends: Go's server keeps
// Connection on the request it hands the handler.
func TestConnectionHeaderGuardOnARealListener(t *testing.T) {
	srv := patFreeServer(t, config.PATScopeAny)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	for conn, want := range map[string]int{"Authorization, X-Cluster-Forwarded": http.StatusBadRequest, "keep-alive": http.StatusUnauthorized} {
		c, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "GET /v1/whoami HTTP/1.1\r\nHost: api.example\r\nAuthorization: Bearer avm_payments_unknown\r\nConnection: %s\r\n\r\n", conn)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		_ = c.Close()
		if resp.StatusCode != want {
			t.Errorf("Connection %q: %d, want %d", conn, resp.StatusCode, want)
		}
	}
}

// At the node that runs it, a create from a node acting as itself is refused
// on every create surface, and so is a create target with no forward. The
// route's self-call rule refuses the node first (#2015); clustercreate's
// own check behind it is the second fence (clustercreate forward_rules_test.go).
func TestNodeCreatesOnlyOnAForward(t *testing.T) {
	srv, _ := hopTarget(t)
	for _, path := range []string{"/v1/sandboxes", "/daytona/sandbox", "/e2b/sandboxes", "/e2b/v2/sandboxes", "/runloop/v1/devboxes"} {
		body := `{}`
		if strings.HasPrefix(path, "/e2b") {
			body = `{"templateID":"base"}`
		} else if path == "/v1/sandboxes" {
			body = `{"image":"alpine"}`
		}
		for _, tc := range []struct {
			name   string
			bearer string
			header map[string]string
			status int
			says   string
		}{
			{"a node as itself", "", nil, http.StatusForbidden, nodeSelfCallRefusal},
			{"a node as itself with a create target", "", createTarget, http.StatusForbidden, nodeSelfCallRefusal},
			{"a user's create target with no forward", "avm_payments", createTarget, http.StatusBadRequest, "a create target is taken only from a forwarded create"},
		} {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			req.RemoteAddr = "10.0.0.9:7002"
			req.Header.Set("Content-Type", "application/json")
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			req.TLS = peerTLSRole("edge-1", controlplane.NodeRoleServer)
			req = req.WithContext(cluster.ContextWithInternalPeer(req.Context(), "edge-1"))
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.says) {
				t.Errorf("%s %s: %d %s, want %d %q", path, tc.name, rec.Code, strings.TrimSpace(rec.Body.String()), tc.status, tc.says)
			}
		}
	}
}

// A sandbox token forwarded to the sandbox's owner through the real peer
// proxy is checked there, against the owner's row, whatever the client's
// Connection header names: a revoked token gets 401 and never reaches
// toolboxd, and a token issued after the revoke works.
func TestRevokedSandboxTokenThroughThePeerProxy(t *testing.T) {
	up := &toolboxUpstream{}
	tb := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.paths = append(up.paths, r.Method+" "+r.URL.Path)
		up.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(tb.Close)
	u, _ := url.Parse(tb.URL)
	toolboxPort, _ := strconv.Atoi(u.Port())
	cipher, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	st := storeWith(t, "owner")
	svc := service.New(config.Config{EnableCluster: true, ToolboxPort: toolboxPort, SandboxTokenMaxTTL: time.Hour}, discardLogger(), st, nil, nil, nil, cipher, nil, nil)
	sb := ownedSandbox("sb-owned", "payments")
	sb.ContainerIP, sb.ToolboxToken = u.Hostname(), "toolbox-secret"
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	svc.AttachCluster(&openGateCluster{peerSideCluster{Noop: cluster.NewNoop("owner-1", "", ""), edge: "edge-1"}})
	owner := NewServer(discardLogger(), svc, nil, nil, config.Config{IdentityEnabled: true, EnableCluster: true}, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, stubTokens()))
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = peerTLSRole("edge-1", controlplane.NodeRoleServer)
		owner.Handler().ServeHTTP(w, r.WithContext(cluster.ContextWithInternalPeer(r.Context(), "edge-1")))
	}))
	t.Cleanup(target.Close)

	_, revoked := issueToken(t, owner, "avm_payments", "sb-owned", `{"expires_in":"10m"}`)
	if rec, _ := revokeTokens(t, owner, "avm_payments", "sb-owned"); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
	}
	_, fresh := issueToken(t, owner, "avm_payments", "sb-owned", `{"expires_in":"10m"}`)
	tokenAccess := controlplane.Access{Principal: controlplane.Principal{Kind: controlplane.PrincipalSandboxToken, ID: "sbt"},
		SandboxToken: &sandboxtoken.Claims{SandboxID: "sb-owned"}}
	files := hopRoute{"toolbox files", http.MethodGet, "/v1/sandboxes/sb-owned/toolbox/files", "", nil}
	for _, conn := range []string{"", "X-Cluster-Forwarded", "Authorization, X-Cluster-Forwarded, " + cluster.PeerNodeIDHeader} {
		if rec := sendThroughPeerProxy(t, target, files, revoked.Token, tokenAccess, conn); rec.Code != http.StatusUnauthorized {
			t.Errorf("revoked token, Connection %q: %d %s, want 401", conn, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
	if seen, _ := up.seen(); len(seen) != 0 {
		t.Fatalf("toolboxd saw %v from a revoked token", seen)
	}
	if rec := sendThroughPeerProxy(t, target, files, fresh.Token, tokenAccess, "X-Cluster-Forwarded"); rec.Code != http.StatusNoContent {
		t.Fatalf("a token issued after the revoke: %d %s", rec.Code, rec.Body.String())
	}
}
