package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/aerol-ai/microvm/internal/config"
)

// gatewayPeer answers the gateway calls with status (0: a good answer),
// with a certificate that names role, and counts the calls it took.
func gatewayPeer(t *testing.T, ca *ClusterCA, nodeID, role string, status int, calls *atomic.Int32) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if status != 0 {
			http.Error(w, "refused", status)
			return
		}
		switch r.URL.Path {
		case PublicInternalGatewayKeysPath:
			// A signer gateway at generation 3 sends its revoked list to a
			// reader that holds an older one.
			out := GatewayKeysAnswer{GatewayKeys: GatewayKeys{Generation: 3, Entries: [][]byte{[]byte(nodeID)}}}
			if after, err := strconv.ParseUint(r.URL.Query().Get(RevokedAfterParam), 10, 64); err == nil && after < 3 {
				out.Revoked = map[string]int64{"tok_0123456789ab": 2_000_000_000}
			}
			_ = json.NewEncoder(w).Encode(out)
		case PublicInternalSandboxTokenSignPath:
			_ = json.NewEncoder(w).Encode(SandboxTokenSignResponse{Token: "avmst_" + nodeID, KeyID: 1<<30 | 3})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return tokenForwardServer(t, ca, nodeID, role, h).URL
}

func gw(id, url string) Member {
	return Member{NodeID: id, InternalURL: url, Alive: true, Role: config.NodeRoleIngress}
}

// The gateway calls go only to a peer whose certificate names the ingress
// role. A worker that gossips the role is skipped and never answers.
func TestGatewayCallsGoOnlyToProvenGateways(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var workerCalls, gatewayCalls atomic.Int32
	workerURL := gatewayPeer(t, ca, "wkr-other", JoinRoleWorker, 0, &workerCalls)
	serverURL := gatewayPeer(t, ca, "srv-1", JoinRoleServer, 0, &workerCalls)
	gatewayURL := gatewayPeer(t, ca, "gw-1", JoinRoleIngress, 0, &gatewayCalls)
	ctx := context.Background()

	alone := signingAgent(base, gw("wkr-other", workerURL), gw("srv-1", serverURL))
	if got, err := alone.FetchGatewayKeysFromGateways(ctx, 0); !errors.Is(err, ErrPeerCertNotGateway) || got.Generation != 0 {
		t.Fatalf("a non-gateway answered the feed: %+v, %v", got, err)
	}
	if _, err := alone.SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)}); !errors.Is(err, ErrPeerCertNotGateway) {
		t.Fatalf("a non-gateway signed: %v", err)
	}

	both := signingAgent(base, gw("wkr-other", workerURL), gw("srv-1", serverURL), gw("gw-1", gatewayURL))
	for i := range 20 {
		// The reader names the generation of the revoked list it holds;
		// the list comes only while that is below the gateway's.
		after := uint64(i % 4)
		got, err := both.FetchGatewayKeysFromGateways(ctx, after)
		if err != nil || got.Generation != 3 || string(got.Entries[0]) != "gw-1" || (len(got.Revoked) == 1) != (after < 3) {
			t.Fatalf("feed after %d = %+v, %v", after, got, err)
		}
		resp, err := both.SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)})
		if err != nil || resp.Token != "avmst_gw-1" {
			t.Fatalf("sign = %+v, %v", resp, err)
		}
	}
	if n := workerCalls.Load(); n != 0 {
		t.Fatalf("%d calls reached a worker's or a server's certificate", n)
	}
	if gatewayCalls.Load() != 40 {
		t.Fatalf("the gateway took %d calls", gatewayCalls.Load())
	}
}

// A gateway that answers 503 (it holds no signing state now), or that
// cannot be reached, is passed over; any other refusal is the answer.
func TestGatewayCallsPassOverAGatewayWithNoState(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var calls atomic.Int32
	busyURL := gatewayPeer(t, ca, "gw-busy", JoinRoleIngress, http.StatusServiceUnavailable, &calls)
	goodURL := gatewayPeer(t, ca, "gw-good", JoinRoleIngress, 0, &calls)
	ctx := context.Background()
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	goneURL := "https://" + gone.Addr().String()
	_ = gone.Close()

	a := signingAgent(base, gw("gw-busy", busyURL), gw("gw-gone", goneURL), gw("gw-good", goodURL))
	for range 10 {
		if got, err := a.FetchGatewayKeysFromGateways(ctx, 0); err != nil || string(got.Entries[0]) != "gw-good" {
			t.Fatalf("feed = %+v, %v", got, err)
		}
	}
	if _, err := signingAgent(base, gw("gw-busy", busyURL)).FetchGatewayKeysFromGateways(ctx, 0); !isStatus(err, http.StatusServiceUnavailable) {
		t.Fatalf("only a busy gateway: %v", err)
	}

	forbiddenURL := gatewayPeer(t, ca, "gw-no", JoinRoleIngress, http.StatusForbidden, &calls)
	before := calls.Load()
	_, err = signingAgent(base, gw("gw-no", forbiddenURL)).SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)})
	if !isStatus(err, http.StatusForbidden) || calls.Load() != before+1 {
		t.Fatalf("a refusal: %v (%d calls)", err, calls.Load()-before)
	}
}

// Only live members that gossip the ingress role are tried, never this
// node, and nothing goes out with no gateway, no internal client, or a
// body that does not encode.
func TestGatewayMembers(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var calls atomic.Int32
	url := gatewayPeer(t, ca, "gw-1", JoinRoleIngress, 0, &calls)
	ctx := context.Background()
	members := []Member{
		{NodeID: "wkr-1", InternalURL: url, Alive: true, Role: config.NodeRoleIngress}, // this node
		{NodeID: "gw-dead", InternalURL: url, Alive: false, Role: config.NodeRoleIngress},
		{NodeID: "gw-nourl", Alive: true, Role: config.NodeRoleIngress},
		{NodeID: "gw-norole", InternalURL: url, Alive: true},
		{NodeID: "srv-1", InternalURL: url, Alive: true, Role: config.NodeRoleServer},
		{NodeID: "", InternalURL: url, Alive: true, Role: config.NodeRoleIngress},
		{NodeID: "mixed-1", InternalURL: url, Alive: true, Role: config.NodeRoleMixed},
		gw("gw-1", url),
	}
	got := map[string]bool{}
	for _, m := range signingAgent(base, members...).gatewayMembers() {
		got[m.NodeID] = true
	}
	if len(got) != 2 || !got["gw-1"] || !got["mixed-1"] {
		t.Fatalf("gateway members = %v", got)
	}
	if _, err := signingAgent(base, members[:6]...).FetchGatewayKeysFromGateways(ctx, 0); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("no gateway: %v", err)
	}
	if _, err := signingAgent(nil, gw("gw-1", url)).FetchGatewayKeysFromGateways(ctx, 0); !errors.Is(err, ErrPeerCertNotGateway) {
		t.Fatalf("no internal client: %v", err)
	}
	if err := signingAgent(base, gw("gw-1", url)).doGatewayJSON(ctx, http.MethodPost, PublicInternalSandboxTokenSignPath, make(chan int), nil); err == nil {
		t.Fatal("a body that does not encode went out")
	}
	if (*Agent)(nil).gatewayMembers() != nil || (&Agent{}).gatewayMembers() != nil {
		t.Fatal("an agent with no gossip has gateway members")
	}
	if IngressClientForPeer(&http.Client{}, "gw-1") != nil {
		t.Fatal("a client with no TLS to pin a gateway's certificate with")
	}
	if calls.Load() != 0 {
		t.Fatalf("%d calls went out", calls.Load())
	}
}
