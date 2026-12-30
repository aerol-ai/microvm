package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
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
			// A signer gateway whose revoked list is at version 3.33 sends
			// the list to a reader that names another version, or none. An
			// empty mark is refused, as the route does, and so is the
			// generation parameter before it, as that build's route does
			// for a mark.
			q := r.URL.Query()
			if q.Has(RevokedMarkParam) && q.Get(RevokedMarkParam) == "" || q.Has("revoked_after") {
				http.Error(w, "bad revoked_mark", http.StatusBadRequest)
				return
			}
			out := GatewayKeysAnswer{GatewayKeys: GatewayKeys{Generation: 3, Entries: [][]byte{[]byte(nodeID)}}}
			if q.Get(RevokedMarkParam) != "3.33" {
				out.Revoked = map[string]int64{"tok_0123456789ab": 2_000_000_000}
			}
			_ = json.NewEncoder(w).Encode(out)
		case PublicInternalSandboxTokenSignPath:
			_ = json.NewEncoder(w).Encode(SandboxTokenSignResponse{Token: "avmst_" + nodeID, KeyID: 1<<30 | 3})
		case PublicInternalActionLogMatchPath:
			// Every call is found, at the event number of its place in the
			// question, on a "route" that names the gateway.
			var req ActionLogMatchRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			var out ActionLogMatchResponse
			for i, q := range req.Calls {
				out.Answers = append(out.Answers, ActionLogMatchAnswer{CallID: q.CallID, State: ActionLogMatchFound, Seq: uint64(i + 1), Route: nodeID})
			}
			_ = json.NewEncoder(w).Encode(out)
		case PublicInternalIdentityTokenSignPath:
			var req IdentityTokenSignRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(IdentityTokenSignResponse{Token: "jwt." + nodeID + "." + req.SandboxID, KeyID: "kid-1", KeyEntry: []byte("entry")})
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
	if got, err := alone.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{}); !errors.Is(err, ErrPeerCertNotGateway) || got.Generation != 0 {
		t.Fatalf("a non-gateway answered the feed: %+v, %v", got, err)
	}
	if _, err := alone.SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)}); !errors.Is(err, ErrPeerCertNotGateway) {
		t.Fatalf("a non-gateway signed: %v", err)
	}

	both := signingAgent(base, gw("wkr-other", workerURL), gw("srv-1", serverURL), gw("gw-1", gatewayURL))
	for i := range 20 {
		// The reader names the version of the revoked list it holds, or
		// none; the list comes unless that is the gateway's.
		after := []string{"", "1.11", "3.33", "3.34"}[i%4]
		got, err := both.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{RevokedMark: after})
		if err != nil || got.Generation != 3 || string(got.Entries[0]) != "gw-1" || (len(got.Revoked) == 1) != (after != "3.33") {
			t.Fatalf("feed after %q = %+v, %v", after, got, err)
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
		if got, err := a.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{}); err != nil || string(got.Entries[0]) != "gw-good" {
			t.Fatalf("feed = %+v, %v", got, err)
		}
	}
	if _, err := signingAgent(base, gw("gw-busy", busyURL)).FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{}); !isStatus(err, http.StatusServiceUnavailable) {
		t.Fatalf("only a busy gateway: %v", err)
	}

	forbiddenURL := gatewayPeer(t, ca, "gw-no", JoinRoleIngress, http.StatusForbidden, &calls)
	before := calls.Load()
	_, err = signingAgent(base, gw("gw-no", forbiddenURL)).SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)})
	if !isStatus(err, http.StatusForbidden) || calls.Load() != before+1 {
		t.Fatalf("a refusal: %v (%d calls)", err, calls.Load()-before)
	}
}

// A cloud-identity token is signed by a gateway, never by a peer that
// only gossips the role, with the sandbox id trimmed and the key entry
// passed on. A gateway with no state (503) is passed over, and a 410 is a
// role taken off the allow list, as from a server.
func TestSignIdentityTokenAtGateway(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var other, calls atomic.Int32
	serverURL := gatewayPeer(t, ca, "srv-1", JoinRoleServer, 0, &other)
	busyURL := gatewayPeer(t, ca, "gw-busy", JoinRoleIngress, http.StatusServiceUnavailable, &calls)
	goodURL := gatewayPeer(t, ca, "gw-1", JoinRoleIngress, 0, &calls)
	goneURL := gatewayPeer(t, ca, "gw-gone", JoinRoleIngress, http.StatusGone, &calls)
	ctx := context.Background()
	req := IdentityTokenSignRequest{SandboxID: " sb-1 ", IncarnationID: "inc-1"}

	if _, err := signingAgent(base, gw("srv-1", serverURL)).SignIdentityTokenAtGateway(ctx, req); !errors.Is(err, ErrPeerCertNotGateway) {
		t.Fatalf("a server's certificate signed: %v", err)
	}
	a := signingAgent(base, gw("srv-1", serverURL), gw("gw-busy", busyURL), gw("gw-1", goodURL))
	for range 10 {
		resp, err := a.SignIdentityTokenAtGateway(ctx, req)
		if err != nil || resp.Token != "jwt.gw-1.sb-1" || resp.KeyID != "kid-1" || string(resp.KeyEntry) != "entry" {
			t.Fatalf("sign = %+v, %v", resp, err)
		}
	}
	if n := other.Load(); n != 0 {
		t.Fatalf("%d calls reached a server's certificate", n)
	}
	_, err := signingAgent(base, gw("gw-gone", goneURL)).SignIdentityTokenAtGateway(ctx, req)
	if !errors.Is(err, ErrIdentityRoleGone) {
		t.Fatalf("a role off the allow list: %v", err)
	}
	if _, err := signingAgent(base, gw("gw-busy", busyURL)).SignIdentityTokenAtGateway(ctx, req); errors.Is(err, ErrIdentityRoleGone) || !isStatus(err, http.StatusServiceUnavailable) {
		t.Fatalf("only a gateway with no state: %v", err)
	}
	if _, err := signingAgent(base).SignIdentityTokenAtGateway(ctx, req); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("no gateway: %v", err)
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
	if _, err := signingAgent(base, members[:6]...).FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{}); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("no gateway: %v", err)
	}
	if _, err := signingAgent(nil, gw("gw-1", url)).FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{}); !errors.Is(err, ErrPeerCertNotGateway) {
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

// #2228: a worker's floor reset reads the feed from every live gateway,
// not the first that answers, in node id order. A gateway that refuses, a
// peer that does not prove the ingress role, and a gateway that answers
// 503 are each in the list with their error; nothing is sent twice, and
// with no gateway at all the read fails.
func TestFetchGatewayKeysFromEveryGateway(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var calls, notCalls atomic.Int32
	a := signingAgent(base,
		gw("gw-2", gatewayPeer(t, ca, "gw-2", JoinRoleIngress, 0, &calls)),
		gw("gw-1", gatewayPeer(t, ca, "gw-1", JoinRoleIngress, 0, &calls)),
		gw("gw-3", gatewayPeer(t, ca, "gw-3", JoinRoleIngress, http.StatusServiceUnavailable, &calls)),
		gw("wkr-9", gatewayPeer(t, ca, "wkr-9", JoinRoleWorker, 0, &notCalls)),
	)
	got, err := a.FetchGatewayKeysFromEveryGateway(context.Background(), GatewayKeysAsk{SignIn: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		id    string
		entry string
		err   error
	}{{"gw-1", "gw-1", nil}, {"gw-2", "gw-2", nil}, {"gw-3", "", nil}, {"wkr-9", "", ErrPeerCertNotGateway}}
	if len(got) != len(want) {
		t.Fatalf("answers = %+v, want %d", got, len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.NodeID != w.id {
			t.Fatalf("answer %d is from %s, want %s", i, g.NodeID, w.id)
		}
		if w.entry != "" {
			if g.Err != nil || len(g.Answer.Entries) != 1 || string(g.Answer.Entries[0]) != w.entry {
				t.Fatalf("%s = %+v, %v", w.id, g.Answer, g.Err)
			}
			continue
		}
		if g.Err == nil || g.Answer.Generation != 0 {
			t.Fatalf("%s answered %+v, want only an error", w.id, g.Answer)
		}
		if w.err != nil && !errors.Is(g.Err, w.err) {
			t.Fatalf("%s: %v, want %v", w.id, g.Err, w.err)
		}
	}
	if !isStatus(got[2].Err, http.StatusServiceUnavailable) {
		t.Fatalf("gw-3: %v, want its 503", got[2].Err)
	}
	if calls.Load() != 3 || notCalls.Load() != 0 {
		t.Fatalf("gateways took %d calls, others %d; want 3 and 0", calls.Load(), notCalls.Load())
	}
	if _, err := signingAgent(base).FetchGatewayKeysFromEveryGateway(context.Background(), GatewayKeysAsk{}); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("no gateway: %v, want ErrNoGateway", err)
	}
	// A member whose id is blank once trimmed gets no pinned client (the
	// client cache hands back the base client): it is never called through
	// a client that does not check its certificate's role.
	var blankCalls atomic.Int32
	blank := signingAgent(base, gw(" ", gatewayPeer(t, ca, "gw-blank", JoinRoleIngress, 0, &blankCalls)))
	if got, err := blank.FetchGatewayKeysFromEveryGateway(context.Background(), GatewayKeysAsk{}); err != nil || len(got) != 1 || !errors.Is(got[0].Err, ErrPeerCertNotGateway) || blankCalls.Load() != 0 {
		t.Fatalf("a member with a blank id: %+v, %v; %d calls", got, err, blankCalls.Load())
	}
}

// A node with role pins keeps one client per gateway (#2102): its gateway
// calls and its data-plane dials to that gateway share it, so one
// connection pool and one set of TLS handshakes serve both. A refusal is
// both errors, so each caller's errors.Is check still holds; a worker's
// refusal is not a gateway's.
func TestOneIngressClientPerGateway(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var calls atomic.Int32
	gatewayURL := gatewayPeer(t, ca, "gw-1", JoinRoleIngress, 0, &calls)
	// A worker certificate under a name the gossip gives the ingress role.
	notGatewayURL := gatewayPeer(t, ca, "gw-2", JoinRoleWorker, 0, &calls)
	// A server certificate under a name the gossip gives the worker role.
	notWorkerURL := gatewayPeer(t, ca, "wkr-2", JoinRoleServer, 0, &calls)
	a := signingAgent(base, gw("gw-1", gatewayURL), gw("gw-2", notGatewayURL),
		Member{NodeID: "wkr-2", InternalURL: notWorkerURL, Alive: true, Role: config.NodeRoleWorker})
	a.dataPlane = newDataPlanePeers(nil, &a.ingressClients)
	ctx := context.Background()
	get := func(client *http.Client, url string) error {
		resp, err := client.Get(url + PublicInternalGatewayKeysPath)
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	got, err := a.FetchGatewayKeysFromEveryGateway(ctx, GatewayKeysAsk{})
	if err != nil || len(got) != 2 || got[0].Err != nil {
		t.Fatalf("gateway calls: %+v, %v", got, err)
	}
	callClient, ok := a.ingressClients.m.Load("gw-1")
	if !ok {
		t.Fatal("the gateway call kept no client for gw-1")
	}
	dialClient, url, err := a.PeerDialMember(gw("gw-1", gatewayURL))
	if err != nil || get(dialClient, url) != nil {
		t.Fatalf("data-plane dial to gw-1: %v", err)
	}
	if dialClient != callClient.(*http.Client) {
		t.Fatal("the data-plane dial to gw-1 built a second client beside the gateway calls' one")
	}

	// One refusal, both meanings: the gateway call and the data-plane dial
	// to gw-2 see the same error.
	dialClient, url, err = a.PeerDialMember(gw("gw-2", notGatewayURL))
	if err != nil {
		t.Fatal(err)
	}
	for name, refused := range map[string]error{"gateway call": got[1].Err, "data-plane dial": get(dialClient, url)} {
		if !errors.Is(refused, ErrPeerCertNotGateway) || !errors.Is(refused, ErrPeerCertNotGossipedRole) {
			t.Errorf("%s to a worker certificate named gw-2: %v, want both ErrPeerCertNotGateway and ErrPeerCertNotGossipedRole", name, refused)
		}
	}
	dialClient, url, err = a.PeerDialMember(Member{NodeID: "wkr-2", InternalURL: notWorkerURL, Role: config.NodeRoleWorker})
	if err != nil {
		t.Fatal(err)
	}
	if refused := get(dialClient, url); !errors.Is(refused, ErrPeerCertNotGossipedRole) || errors.Is(refused, ErrPeerCertNotGateway) {
		t.Fatalf("a dial to a server certificate named worker wkr-2: %v, want ErrPeerCertNotGossipedRole only", refused)
	}
	// gw-1 took the gateway call and the dial's request; the refused
	// certificates took none.
	if calls.Load() != 2 {
		t.Fatalf("%d calls reached a peer, want 2, both at gw-1", calls.Load())
	}
}
