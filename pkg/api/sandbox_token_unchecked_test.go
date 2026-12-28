package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

// newCellBeforeTheRoot is a remote cell whose signer gateway is ready and
// whose worker, which owns sb-a behind the full API server, has a root
// mount that holds nothing yet (the chart's empty ConfigMap on a new
// install). It returns the worker's server, the gateway's signer, the
// worker's root file and what reached the worker's toolboxd.
func newCellBeforeTheRoot(t *testing.T) (*Server, *gatewaysigner.Signer, string, *toolboxUpstream) {
	t.Helper()
	up := &toolboxUpstream{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.paths = append(up.paths, r.Method+" "+r.URL.Path)
		up.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)
	sb := ownedSandbox("sb-a", "payments")
	sb.ContainerIP, sb.ToolboxToken = host, "toolbox-secret-sb-a"

	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	cell := &execCell{Noop: cluster.NewNoop("wkr-1", "http://wkr-1", ""), owner: sb.OwnerRef}
	gwCfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, SandboxTokenMaxTTL: time.Hour}
	gw := service.New(gwCfg, discardLogger(), nil, nil, nil, nil, ring, nil, nil)
	gw.AttachCluster(cell)
	kube := httptest.NewServer(&execCellSecret{})
	t.Cleanup(kube.Close)
	sst, err := gatewaysigner.NewStore(&kubeapi.KubeClient{Host: kube.URL, Client: kube.Client()}, "aerolvm", "c-gateway-signer", ring)
	if err != nil {
		t.Fatal(err)
	}
	g, err := gatewaysigner.NewSigner(sst, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Sync(context.Background(), 0, true); err != nil {
		t.Fatal(err)
	}
	gw.SetGatewaySigner(g)
	gen, entries, err := g.Entries()
	if err != nil {
		t.Fatal(err)
	}
	cell.gateway = gw
	cell.record = cluster.GatewayKeys{Generation: gen, Entries: entries}

	// The mount of an empty ConfigMap has no file at all.
	rootFile := filepath.Join(t.TempDir(), "roots")
	st := storeWith(t, "unchecked")
	wkCfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker, ClusterOrchestratorRemote: true, ToolboxPort: port, SandboxTokenMaxTTL: time.Hour,
		GatewayRootFile: rootFile}
	wk := service.New(wkCfg, discardLogger(), st, nil, nil, nil, ring, nil, nil)
	if err := st.Create(context.Background(), sb); err != nil {
		t.Fatal(err)
	}
	wk.AttachCluster(cell)
	srv := NewServer(discardLogger(), wk, nil, nil, config.Config{IdentityEnabled: true}, "pat-token", nil,
		WithCredentialAuthenticator(controlplane.PrincipalToken, stubCredential{
			prefix: "avm_",
			kind:   controlplane.PrincipalToken,
			accept: map[string]controlplane.Access{"avm_runner": tokenAccess("payments", controlplane.RoleRunner)},
		}))
	return srv, g, rootFile, up
}

// A new remote cell's worker that holds no gateway key yet answers a
// sandbox token it could not check with 503 and Retry-After on every
// surface that reads one: the v1 toolbox proxy (the one place a sandbox
// token works) and the Daytona, E2B and Runloop facades (which refuse it
// once checked, as before). A client retries a 503; it drops a 401. A
// token the worker can tell is bad with no key keeps its 401. Once the
// worker's mount holds the gateways' root, the same token gets 200 on the
// toolbox, and a flipped signature is a 401 invalid_signature.
func TestSandboxTokenBeforeTheRootIsRetryable(t *testing.T) {
	srv, g, rootFile, up := newCellBeforeTheRoot(t)
	id, _ := sandboxtoken.NewTokenID()
	now := time.Now()
	good, _, err := g.Sign(sandboxtoken.Claims{TokenID: id, SandboxID: "sb-a", Owner: "team:payments", IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	dot := strings.LastIndexByte(good, '.')
	sig, err := base64.RawURLEncoding.Strict().DecodeString(good[dot+1:])
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	flipped := good[:dot+1] + base64.RawURLEncoding.EncodeToString(sig)
	other, _ := secrets.NewCipher("", filepath.Join(t.TempDir(), "other"))
	ringSigned, _, err := sandboxtoken.Sign(other, sandboxtoken.Claims{TokenID: id, SandboxID: "sb-a", Owner: "team:payments", IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}

	type surface struct {
		name, method, path, body string
		apiKey                   bool // E2B: the token in X-API-KEY, as its SDKs send it
		goodAfter                int  // a good token once the worker can check it
	}
	surfaces := []surface{
		{"the v1 toolbox", http.MethodPost, "/v1/sandboxes/sb-a/toolbox/process/execute", `{"command":"ls"}`, false, http.StatusNoContent},
		{"the v1 sessions", http.MethodGet, "/v1/sandboxes/sb-a/sessions", "", false, http.StatusNoContent},
		{"the Daytona toolbox", http.MethodGet, "/daytona/toolbox/sb-a/files", "", false, http.StatusForbidden},
		{"E2B", http.MethodGet, "/e2b/sandboxes", "", true, http.StatusForbidden},
		{"Runloop", http.MethodGet, "/runloop/v1/devboxes", "", false, http.StatusForbidden},
	}
	call := func(s surface, raw string) *httptest.ResponseRecorder {
		t.Helper()
		if s.apiKey {
			return do(t, srv, s.method, s.path, "", s.body, map[string]string{"X-API-KEY": raw})
		}
		return do(t, srv, s.method, s.path, raw, s.body, nil)
	}
	for _, tc := range []struct {
		name, raw string
		status    int
		says      string
	}{
		{"the gateway's token", good, http.StatusServiceUnavailable, "retry"},
		{"a flipped signature", flipped, http.StatusServiceUnavailable, "retry"},
		{"a key id no gateway may use", ringSigned, http.StatusUnauthorized, `"reason":"invalid_signature"`},
		{"malformed", sandboxtoken.Prefix + "garbage", http.StatusUnauthorized, `"reason":"malformed"`},
	} {
		for _, s := range surfaces {
			rec := call(s, tc.raw)
			if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.says) {
				t.Fatalf("before the root, %s on %s: %d %s, want %d saying %s", tc.name, s.name, rec.Code, rec.Body.String(), tc.status, tc.says)
			}
			if tc.status == http.StatusServiceUnavailable && rec.Header().Get("Retry-After") != strconv.Itoa(identityStaleRetryAfter) {
				t.Fatalf("%s on %s: Retry-After %q", tc.name, s.name, rec.Header().Get("Retry-After"))
			}
			if strings.Contains(rec.Body.String(), tc.raw) {
				t.Fatalf("%s on %s: the answer echoes the token", tc.name, s.name)
			}
		}
	}
	if paths, _ := up.seen(); len(paths) != 0 {
		t.Fatalf("toolboxd saw %v before the worker could check a token", paths)
	}

	// The gateways' root reaches the worker's mount. The next mint reads
	// the entries at once (gateway_signing.go); any other check reads them
	// at its first miss after the 5 s retry wait.
	root, ok := g.Root()
	if !ok {
		t.Fatal("the gateway holds no root")
	}
	if err := os.WriteFile(rootFile, []byte(gatewaysigner.FormatRoots([]ed25519.PublicKey{root})), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec, _ := issueToken(t, srv, "avm_runner", "sb-a", `{"expires_in":"10m"}`); rec.Code != http.StatusCreated {
		t.Fatalf("the mint once the mount holds the root: %d %s", rec.Code, rec.Body.String())
	}
	for _, s := range surfaces {
		if rec := call(s, good); rec.Code != s.goodAfter {
			t.Fatalf("the same token on %s once the worker can check it: %d %s, want %d", s.name, rec.Code, rec.Body.String(), s.goodAfter)
		}
		rec := call(s, flipped)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), `"reason":"invalid_signature"`) {
			t.Fatalf("a flipped signature on %s with the key held: %d %s, want 401 invalid_signature", s.name, rec.Code, rec.Body.String())
		}
	}
	if paths, _ := up.seen(); len(paths) != 2 {
		t.Fatalf("toolboxd saw %v, want the good token's two calls", paths)
	}
}

// The authenticator maps only ErrUnchecked to the stale 503; every other
// verify error is the 401 with its reason, as before.
func TestSandboxTokenAuthenticatorUnchecked(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		reason string
	}{
		{sandboxtoken.ErrUnchecked, http.StatusServiceUnavailable, "stale"},
		{sandboxtoken.ErrInvalidSignature, http.StatusUnauthorized, "invalid_signature"},
		{sandboxtoken.ErrMalformed, http.StatusUnauthorized, "malformed"},
		{sandboxtoken.ErrExpired, http.StatusUnauthorized, "expired"},
	} {
		a := sandboxTokenAuthenticator{verify: func(string) (sandboxtoken.Claims, error) { return sandboxtoken.Claims{}, tc.err }}
		_, matched, err := a.Authenticate(nil, sandboxtoken.Prefix+"x")
		if !matched {
			t.Fatal("an avmst_ bearer is always matched")
		}
		f := mapAuthFailure(string(controlplane.PrincipalSandboxToken), err)
		if f.status != tc.status || f.reason != tc.reason {
			t.Fatalf("%v: %d %s, want %d %s", tc.err, f.status, f.reason, tc.status, tc.reason)
		}
		if tc.status == http.StatusServiceUnavailable && f.retryAfter != identityStaleRetryAfter {
			t.Fatalf("%v: Retry-After %d", tc.err, f.retryAfter)
		}
	}
}
