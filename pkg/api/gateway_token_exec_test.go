package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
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
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// execCellSecret is the kube-apiserver for the gateway signer's Secret,
// with the resourceVersion check the signer's writes rely on.
type execCellSecret struct {
	mu      sync.Mutex
	data    map[string]any
	version int
}

func (f *execCellSecret) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodPut {
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		if md, _ := in["metadata"].(map[string]any); md["resourceVersion"] != strconv.Itoa(f.version) {
			http.Error(w, "conflict", http.StatusConflict)
			return
		}
		f.version++
		f.data, _ = in["data"].(map[string]any)
	}
	obj := map[string]any{"metadata": map[string]any{"resourceVersion": strconv.Itoa(f.version)}}
	if f.data != nil {
		obj["data"] = f.data
	}
	_ = json.NewEncoder(w).Encode(obj)
}

// execCell is a remote cell as both its nodes see it: the cell's copy of
// the gateway key entries (which the test may add to, as a cell could),
// one signer gateway, and the leader's placement of sb-a on wkr-1.
type execCell struct {
	*cluster.Noop
	mu      sync.Mutex
	record  cluster.GatewayKeys
	reads   int
	gateway *service.Service
	owner   string
}

func (c *execCell) FetchGatewayKeys(context.Context) (cluster.GatewayKeys, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return c.record, nil
}

func (c *execCell) readCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

func (c *execCell) FetchGatewayKeysFromGateways(context.Context, cluster.GatewayKeysAsk) (cluster.GatewayKeysAnswer, error) {
	return cluster.GatewayKeysAnswer{}, errors.New("no gateway answered")
}

func (c *execCell) PublishGatewayKeys(_ context.Context, k cluster.GatewayKeys) (cluster.GatewayKeys, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record = k
	return k, nil
}

func (c *execCell) SignSandboxTokenAtGateway(ctx context.Context, req cluster.SandboxTokenSignRequest) (cluster.SandboxTokenSignResponse, error) {
	return c.gateway.SignSandboxTokenAtGatewayFor(ctx, "wkr-1", cluster.JoinRoleWorker, req.Claims)
}

func (c *execCell) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if id == "sb-a" {
			out[id] = cluster.Placement{SandboxID: id, OwnerNodeID: "wkr-1", OwnerRef: c.owner}
		}
	}
	return out, nil
}

// A remote cell's worker runs exec for a token its gateways signed, and
// refuses one signed with a key the cell added, even with that key's
// entry in the cell's copy at a higher generation: toolboxd never sees
// the call (Phase 4b: "a token signed with an added key cannot call
// exec").
func TestAddedKeyTokenCannotExec(t *testing.T) {
	up := &toolboxUpstream{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.paths = append(up.paths, r.Method+" "+r.URL.Path)
		up.auths = append(up.auths, r.Header.Get("Authorization"))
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

	// The signer gateway: its Secret read once, its entries published.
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
	// The worker's mount of the root ConfigMap: the gateways' root (#2004).
	root, ok := g.Root()
	if !ok {
		t.Fatal("the gateway holds no root")
	}
	rootFile := filepath.Join(t.TempDir(), "roots")
	if err := os.WriteFile(rootFile, []byte(gatewaysigner.FormatRoots([]ed25519.PublicKey{root})), 0o600); err != nil {
		t.Fatal(err)
	}
	cell.gateway = gw
	cell.record = cluster.GatewayKeys{Generation: gen, Entries: entries}

	// The worker that owns sb-a, behind the full API server.
	st := storeWith(t, "exec")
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

	// A key is added that no gateway made: an entry signed with the data
	// ring's key, which every worker holds (#2004: before the root, every
	// node took it), at a higher generation, so it would win if anything
	// took it. It is added before the worker reads the cell's copy at all
	// (a mint reads it too), so the forged exec below is the worker's
	// first read and is refused for the entry's signer, not only for an
	// unknown key id (review F2: added after a read, the worker's 5 s wait
	// between reads hid the entry).
	_, added, _ := ed25519.GenerateKey(rand.Reader)
	addedID := signedkey.GatewayKeyIDBit | 9
	ringKey, err := ring.RingSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := signedkey.Sign(ringKey, signedkey.Entry{Use: signedkey.UseSandboxToken, KeyID: strconv.FormatUint(uint64(addedID), 10), Generation: gen + 1, Public: added.Public()})
	if err != nil {
		t.Fatal(err)
	}
	cell.mu.Lock()
	cell.record = cluster.GatewayKeys{Generation: gen + 1, Entries: append(append([][]byte(nil), entries...), entry)}
	cell.mu.Unlock()
	readsBefore := cell.readCount()

	id, _ := sandboxtoken.NewTokenID()
	now := time.Now()
	forged, _, err := sandboxtoken.Sign(addedSigner{kid: addedID, priv: added},
		sandboxtoken.Claims{TokenID: id, SandboxID: "sb-a", Owner: sb.OwnerRef, IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if rr := do(t, srv, http.MethodPost, "/v1/sandboxes/sb-a/toolbox/process/execute", forged, `{"command":"ls"}`, nil); rr.Code != http.StatusUnauthorized {
		t.Fatalf("exec with the cell's key: %d %s", rr.Code, rr.Body.String())
	}
	if cell.readCount() == readsBefore {
		t.Fatal("the worker refused the forged token without reading the cell's copy, which holds the added key")
	}
	if paths, _ := up.seen(); len(paths) != 0 {
		t.Fatalf("toolboxd saw %v, want no call", paths)
	}
	// The gateways still sign, and their token runs.
	rec, tok := issueToken(t, srv, "avm_runner", "sb-a", `{"expires_in":"10m"}`)
	if rec.Code != http.StatusCreated || tokenKeyID(tok.Token) != strconv.FormatUint(uint64(signedkey.GatewayKeyIDBit|1), 10) {
		t.Fatalf("mint through the gateway: %d %s", rec.Code, rec.Body.String())
	}
	if rr := do(t, srv, http.MethodPost, "/v1/sandboxes/sb-a/toolbox/process/execute", tok.Token, `{"command":"ls"}`, nil); rr.Code != http.StatusNoContent {
		t.Fatalf("exec with the gateway's token after the add: %d %s", rr.Code, rr.Body.String())
	}
	if paths, _ := up.seen(); len(paths) != 1 {
		t.Fatalf("toolboxd saw %v, want only the gateway token's call", paths)
	}
}

// tokenKeyID is the key id a token names: avmst_<kid>.<payload>.<sig>.
func tokenKeyID(raw string) string {
	kid, _, _ := strings.Cut(strings.TrimPrefix(raw, sandboxtoken.Prefix), ".")
	return kid
}

// addedSigner signs tokens with a key the cell added.
type addedSigner struct {
	kid  uint32
	priv ed25519.PrivateKey
}

func (k addedSigner) SandboxTokenSigner() (uint32, ed25519.PrivateKey, error) {
	return k.kid, k.priv, nil
}
