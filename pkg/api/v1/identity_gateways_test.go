package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cloudidentity"
	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/gatewaysigner"
	"github.com/aerol-ai/microvm/internal/kubeapi"
	"github.com/aerol-ai/microvm/internal/service"
	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/aerol-ai/microvm/pkg/secrets"
)

const edgeIssuer = "https://edge.example.com"

// identityCellCluster is a remote cell's gateway's cluster with cloud
// identity: the leader places sb-1 on wkr-1 with the identity "deploy",
// and the server tier holds that tag on the team's allow list.
type identityCellCluster struct{ *cluster.Noop }

func (c *identityCellCluster) AuthoritativePlacementsByIDs(_ context.Context, ids []string) (map[string]cluster.Placement, error) {
	out := map[string]cluster.Placement{}
	for _, id := range ids {
		if id == "sb-1" {
			out[id] = cluster.Placement{SandboxID: "sb-1", OwnerNodeID: "wkr-1", OwnerRef: "team:a",
				Spec: &models.CreateSandboxRequest{Image: "alpine", Identity: &models.IdentityRequest{RoleTag: "deploy"}}}
		}
	}
	return out, nil
}

func (c *identityCellCluster) ReadIdentity(_ context.Context, req cluster.IdentityReadRequest) (cluster.IdentityReadResponse, error) {
	return cluster.IdentityReadResponse{Roles: []cluster.IdentityRoleRecord{{Owner: req.Owner, Tag: "deploy", MinRole: "runner"}}}, nil
}

func (c *identityCellCluster) WriteIdentity(context.Context, cluster.IdentityWriteRequest) (cluster.IdentityWriteResponse, error) {
	return cluster.IdentityWriteResponse{}, nil
}

// identityNode is a remote cell's node with SB_IDENTITY_ISSUER_URL set:
// a signer gateway that keeps the identity keys (synced: it has read its
// Secret once), or, with role worker or server, a node that keeps none.
func identityNode(t *testing.T, role string, synced bool) *handlers {
	t.Helper()
	return identityNodeWith(t, role, synced, edgeIssuer)
}

// identityNodeWith is identityNode with its own issuer URL; "" is a node
// with cloud identity off.
func identityNodeWith(t *testing.T, role string, synced bool, issuer string) *handlers {
	t.Helper()
	ring, err := secrets.NewCipher("", filepath.Join(t.TempDir(), "key"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{EnableCluster: true, NodeRole: role, ClusterOrchestratorRemote: true, SandboxTokenMaxTTL: time.Hour,
		IdentityIssuerURL: issuer, IdentityKeyLead: cloudidentity.MinNextKeyLead}
	if role == config.NodeRoleServer {
		cfg.ClusterOrchestratorRemote, cfg.ClusterLinkListenAddr = false, "127.0.0.1:7443"
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc := service.New(cfg, logger, nil, nil, nil, nil, ring, nil, nil)
	svc.AttachCluster(&identityCellCluster{Noop: cluster.NewNoop("node-1", "http://node-1", "")})
	if role == config.NodeRoleIngress {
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
		if err := g.EnableIdentity(cloudidentity.MinNextKeyLead); err != nil {
			t.Fatal(err)
		}
		if synced {
			// One pass: the state and its identity keys.
			if _, err := g.Sync(context.Background(), 0, true); err != nil {
				t.Fatal(err)
			}
		}
		svc.SetGatewaySigner(g)
	}
	return &handlers{deps: Deps{Service: svc, Logger: logger}}
}

func signIdentityAt(h *handlers, peer, role string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(cluster.IdentityTokenSignRequest{SandboxID: "sb-1"})
	rr := httptest.NewRecorder()
	h.clusterInternalIdentityTokenSign(rr, asRolePeer(httptest.NewRequest(http.MethodPost, cluster.PublicInternalIdentityTokenSignPath, bytes.NewReader(raw)), peer, role))
	return rr
}

// In a remote cell the identity sign route signs at a signer gateway, for
// the sandbox's owner worker only, and sends the key's signed entry; a
// server's or a gateway's certificate is refused, a gateway with no state
// answers 503 so the worker asks the next one, and a remote cell's server
// signs nothing.
func TestIdentitySignRouteAtAGateway(t *testing.T) {
	h := identityNode(t, config.NodeRoleIngress, true)
	rr := signIdentityAt(h, "wkr-1", cluster.JoinRoleWorker)
	var resp cluster.IdentityTokenSignResponse
	if rr.Code != http.StatusOK || json.Unmarshal(rr.Body.Bytes(), &resp) != nil || resp.Token == "" || len(resp.KeyEntry) == 0 || resp.Claims.Sandbox != "sb-1" {
		t.Fatalf("the owner = %d %s", rr.Code, rr.Body.String())
	}
	for _, tc := range []struct{ peer, role string }{
		{"srv-1", cluster.JoinRoleServer},
		{"gw-2", cluster.JoinRoleIngress},
		{"wkr-2", cluster.JoinRoleWorker},
	} {
		if rr := signIdentityAt(h, tc.peer, tc.role); rr.Code != http.StatusForbidden {
			t.Errorf("%s (%s) = %d %s", tc.peer, tc.role, rr.Code, rr.Body.String())
		}
	}
	if rr := signIdentityAt(identityNode(t, config.NodeRoleIngress, false), "wkr-1", cluster.JoinRoleWorker); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a gateway with no state = %d %s", rr.Code, rr.Body.String())
	}
	// A gateway with identity off, in a cell part-way through turning it
	// on: 503, so the worker tries the next gateway (a 404 stops it).
	if rr := signIdentityAt(identityNodeWith(t, config.NodeRoleIngress, true, ""), "wkr-1", cluster.JoinRoleWorker); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("a gateway with identity off = %d %s", rr.Code, rr.Body.String())
	}
	if rr := signIdentityAt(identityNode(t, config.NodeRoleServer, false), "wkr-1", cluster.JoinRoleWorker); rr.Code != http.StatusForbidden {
		t.Fatalf("a remote cell's server = %d %s", rr.Code, rr.Body.String())
	}
}

// The rotate route in a remote cell is served where it lands, never sent
// to a server: a signer gateway rotates (409 until the next key's lead has
// passed), a worker and a remote server refuse (403). Elsewhere it still
// goes to the servers.
func TestIdentityRotateRouteInARemoteCell(t *testing.T) {
	rotate := func(h *handlers) *httptest.ResponseRecorder {
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, PathPrefix+"/identity/keys/rotate", nil)
		req.Header.Set("Authorization", "Bearer avm_x")
		// Through the registered route, as an operator.
		mux := http.NewServeMux()
		RegisterRoutes(mux, Deps{Service: h.deps.Service, Logger: h.deps.Logger, Auth: operatorAuth})
		mux.ServeHTTP(rr, req)
		return rr
	}
	for _, tc := range []struct {
		role   string
		synced bool
		want   int
	}{
		{config.NodeRoleIngress, true, http.StatusConflict},
		{config.NodeRoleIngress, false, http.StatusServiceUnavailable},
		{config.NodeRoleWorker, false, http.StatusForbidden},
		{config.NodeRoleServer, false, http.StatusForbidden},
	} {
		if rr := rotate(identityNode(t, tc.role, tc.synced)); rr.Code != tc.want {
			t.Errorf("%s (synced %t) = %d %s, want %d", tc.role, tc.synced, rr.Code, rr.Body.String(), tc.want)
		}
	}
	plain := &handlers{deps: Deps{Service: service.New(config.Config{EnableCluster: true, NodeRole: config.NodeRoleWorker},
		slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, nil, nil, nil, nil, nil)}}
	if !plain.identityKeysOnServers(nil) {
		t.Fatal("a cell that is not remote keeps its keys on the servers")
	}
}
