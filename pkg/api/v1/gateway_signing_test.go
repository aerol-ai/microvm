package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/aerol-ai/microvm/pkg/sandboxtoken"
	"github.com/aerol-ai/microvm/pkg/secrets"
	"github.com/aerol-ai/microvm/pkg/signedkey"
)

// fakeSignerSecret is the kube-apiserver for the gateway signer's Secret.
type fakeSignerSecret struct {
	mu      sync.Mutex
	data    map[string]any
	version int
}

func (f *fakeSignerSecret) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Method == http.MethodPut {
		var in map[string]any
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &in)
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

// signerCellCluster is a remote cell's gateway's cluster: the leader
// owns sb-1 on wkr-1.
type signerCellCluster struct{ *cluster.Noop }

func (c *signerCellCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if id == "sb-1" {
			out[id] = cluster.Placement{SandboxID: "sb-1", OwnerNodeID: "wkr-1", OwnerRef: "team:a"}
		}
	}
	return out, nil
}

// signerGatewayHandlers is a remote cell's signer gateway; synced, it has
// read its Secret once.
func signerGatewayHandlers(t *testing.T, synced bool) *handlers {
	t.Helper()
	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{EnableCluster: true, NodeRole: config.NodeRoleIngress, ClusterOrchestratorRemote: true, SandboxTokenMaxTTL: time.Hour}
	svc := service.New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, ring, nil, nil)
	svc.AttachCluster(&signerCellCluster{Noop: cluster.NewNoop("gw-1", "http://gw-1", "")})
	srv := httptest.NewServer(&fakeSignerSecret{})
	t.Cleanup(srv.Close)
	st, err := gatewaysigner.NewStore(&kubeapi.KubeClient{Host: srv.URL, Client: srv.Client()}, "aerolvm", "c-gateway-signer", ring)
	if err != nil {
		t.Fatal(err)
	}
	g, err := gatewaysigner.NewSigner(st, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if synced {
		if _, err := g.Sync(context.Background(), 0, true); err != nil {
			t.Fatal(err)
		}
	}
	svc.SetGatewaySigner(g)
	return &handlers{deps: Deps{Service: svc, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}}
}

func signAt(h *handlers, peer, role string) *httptest.ResponseRecorder {
	now := time.Now()
	claims, _ := json.Marshal(sandboxtoken.Claims{Version: 1, TokenID: "stk_" + strings.Repeat("b", 32), SandboxID: "sb-1", Owner: "team:a",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(10 * time.Minute).Unix()})
	raw, _ := json.Marshal(cluster.SandboxTokenSignRequest{Claims: claims})
	rr := httptest.NewRecorder()
	h.clusterInternalSandboxTokenSign(rr, asRolePeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalSandboxTokenSignPath, bytes.NewReader(raw)), peer, role))
	return rr
}

// In a remote cell the sign route signs at a signer gateway, for the
// sandbox's owner worker only (condition 1); a server's or a gateway's
// certificate is refused, and a gateway with no state answers 503 so the
// worker asks the next one. A remote cell's server signs nothing.
func TestSignRouteAtAGateway(t *testing.T) {
	h := signerGatewayHandlers(t, true)
	rr := signAt(h, "wkr-1", cluster.JoinRoleWorker)
	var resp cluster.SandboxTokenSignResponse
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &resp) != nil || resp.KeyID != signedkey.GatewayKeyIDBit|1 {
		t.Fatalf("the owner = %d %s", rr.Code, rr.Body.String())
	}
	for _, tc := range []struct{ peer, role string }{
		{"srv-1", cluster.JoinRoleServer},
		{"gw-2", cluster.JoinRoleIngress},
		{"wkr-2", cluster.JoinRoleWorker},
	} {
		if rr := signAt(h, tc.peer, tc.role); rr.Code != http.StatusForbidden {
			t.Errorf("%s (%s) = %d %s", tc.peer, tc.role, rr.Code, rr.Body.String())
		}
	}
	if rr := signAt(signerGatewayHandlers(t, false), "wkr-1", cluster.JoinRoleWorker); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a gateway with no state = %d", rr.Code)
	}

	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	server := service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleServer, ClusterLinkListenAddr: "127.0.0.1:7443"},
		slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, ring, nil, nil)
	server.AttachCluster(&signerCellCluster{Noop: cluster.NewNoop("srv-1", "http://srv-1", "")})
	if rr := signAt(&handlers{deps: Deps{Service: server}}, "wkr-1", cluster.JoinRoleWorker); rr.Code != http.StatusForbidden {
		t.Fatalf("a remote cell's server = %d %s", rr.Code, rr.Body.String())
	}
}

// A signer gateway answers the key read with its own entries, which a
// worker reads during a link cut (condition 5); 503 while it holds no
// state, so the worker reads the next gateway.
func TestGatewayKeysReadAtAGateway(t *testing.T) {
	read := func(h *handlers, query string) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		h.clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, cluster.PublicInternalGatewayKeysPath+query, nil), "wkr-1", cluster.JoinRoleWorker))
		return rr
	}
	h := signerGatewayHandlers(t, true)
	// A sandbox-token entry and an approval entry, and the Secret's
	// revoked list (none yet) signed at its version, for a reader that
	// holds no list.
	rr := read(h, "")
	var got cluster.GatewayKeysAnswer
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || got.Generation != 1 || len(got.Entries) != 2 ||
		len(got.Revoked) != 0 || len(got.RevokedSigned) == 0 {
		t.Fatalf("a signer gateway = %d %s", rr.Code, rr.Body.String())
	}
	// A reader that holds the list's version (0.0: no revoke yet) gets the
	// entries alone; one that holds another gets the list again.
	for q, list := range map[string]bool{"0.0": false, "1.1": true} {
		rr = read(h, "?"+cluster.RevokedMarkParam+"="+q)
		got = cluster.GatewayKeysAnswer{}
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || len(got.Entries) != 2 || (got.RevokedSigned != nil) != list {
			t.Fatalf("revoked_mark=%s = %d %s", q, rr.Code, rr.Body.String())
		}
	}
	// A node on the build before asks with revoked_after, a generation.
	// The route ignores it, so that node still gets the key entries (and
	// the full list, which it cannot check).
	rr = read(h, "?revoked_after=5")
	got = cluster.GatewayKeysAnswer{}
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil || len(got.Entries) != 2 || got.RevokedSigned == nil {
		t.Fatalf("revoked_after=5 = %d %s", rr.Code, rr.Body.String())
	}
	for _, bad := range []string{"", "1", "x.1", "-1.2", "1.2.3", "18446744073709551616.1"} {
		if rr := read(h, "?"+cluster.RevokedMarkParam+"="+bad); rr.Code != http.StatusBadRequest {
			t.Fatalf("revoked_mark=%s = %d %s", bad, rr.Code, rr.Body.String())
		}
	}
	// The 503 is the signer's own, never a fall-through to the cell's copy:
	// this gateway's cell would answer 200 (review S19).
	off := signerGatewayHandlers(t, false)
	cell := &feedCell{Noop: cluster.NewNoop("gw-1", "http://gw-1", ""), rec: cluster.GatewayKeys{Generation: 7}}
	off.deps.Service.AttachCluster(cell)
	rr = read(off, "")
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), service.ErrGatewaySigningOff.Error()) {
		t.Fatalf("a gateway with no state = %d %s", rr.Code, rr.Body.String())
	}
	if cell.reads != 0 {
		t.Fatalf("a signer gateway with no state read the cell's copy %d times", cell.reads)
	}
}

// feedCell is a server's view of the cell's copy, counting its reads.
type feedCell struct {
	*cluster.Noop
	rec   cluster.GatewayKeys
	reads int
}

func (c *feedCell) GatewayKeys() (cluster.GatewayKeys, bool) { c.reads++; return c.rec, true }

func (c *feedCell) WriteGatewayKeys(context.Context, cluster.GatewayKeys) (cluster.GatewayKeys, error) {
	return c.rec, nil
}

// TestGatewayKeysReadAtAGatewayNotModified (#2104): a signer gateway
// answers a read that names the tag of its entries with none, and says
// so. The revoked list keeps its own rule: sent to a reader that holds
// another version, not to one at the head. Another tag gets the entries.
func TestGatewayKeysReadAtAGatewayNotModified(t *testing.T) {
	h := signerGatewayHandlers(t, true)
	read := func(q url.Values) (*httptest.ResponseRecorder, cluster.GatewayKeysAnswer) {
		t.Helper()
		path := cluster.PublicInternalGatewayKeysPath
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		rr := httptest.NewRecorder()
		h.clusterInternalGatewayKeys(rr, asRolePeer(httptest.NewRequest(http.MethodGet, path, nil), "wkr-1", cluster.JoinRoleWorker))
		var got cluster.GatewayKeysAnswer
		if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &got) != nil {
			t.Fatalf("%s = %d %s", path, rr.Code, rr.Body.String())
		}
		return rr, got
	}
	_, full := read(nil)
	tag := cluster.GatewayKeysTag(full.GatewayKeys)
	for _, tc := range []struct {
		name                string
		q                   url.Values
		entries, list, same bool
	}{
		{"no tag", url.Values{cluster.RevokedMarkParam: {"0.0"}}, true, false, false},
		{"its entries' tag", url.Values{cluster.GatewayKeysTagParam: {tag}}, false, true, true},
		{"its entries' tag, the list's head", url.Values{cluster.GatewayKeysTagParam: {tag}, cluster.RevokedMarkParam: {"0.0"}}, false, false, true},
		{"another tag", url.Values{cluster.GatewayKeysTagParam: {"x"}, cluster.RevokedMarkParam: {"0.0"}}, true, false, false},
	} {
		_, got := read(tc.q)
		if (len(got.Entries) > 0) != tc.entries || (got.RevokedSigned != nil) != tc.list || got.EntriesUnchanged != tc.same || got.Generation != full.Generation {
			t.Errorf("%s: %d entries, list %v, unchanged %v, generation %d", tc.name, len(got.Entries), got.RevokedSigned != nil, got.EntriesUnchanged, got.Generation)
		}
	}
	steady, _ := read(url.Values{cluster.RevokedMarkParam: {"0.0"}})
	cond, _ := read(url.Values{cluster.GatewayKeysTagParam: {tag}, cluster.RevokedMarkParam: {"0.0"}})
	t.Logf("a steady read at a signer gateway: %d body bytes in full, %d not modified", steady.Body.Len(), cond.Body.Len())
}
