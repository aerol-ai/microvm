package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"expvar"
	"net/http"
	"sync/atomic"
	"testing"
)

// cellGenGateway is a gateway for the gateway calls whose answers can carry
// a cell generation id (stamp, "" for none, as every gateway answers) and
// whose status can change between calls (0: a good answer). It records
// whether a call named the node's id (the Seen header).
type cellGenGateway struct {
	stamp  string
	status atomic.Int32
	calls  atomic.Int32
	seen   atomic.Int32
}

func (g *cellGenGateway) serve(t *testing.T, ca *ClusterCA, nodeID string) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.calls.Add(1)
		if r.Header.Get(HeaderCellGenerationSeen) != "" {
			g.seen.Add(1)
		}
		if g.stamp != "" {
			w.Header().Set(HeaderCellGeneration, g.stamp)
		}
		if s := g.status.Load(); s != 0 {
			http.Error(w, "refused", int(s))
			return
		}
		switch r.URL.Path {
		case PublicInternalGatewayKeysPath:
			_ = json.NewEncoder(w).Encode(GatewayKeysAnswer{GatewayKeys: GatewayKeys{Generation: 3, Entries: [][]byte{[]byte(nodeID)}},
				Revoked: map[string]int64{"tok_0123456789ab": 2_000_000_000}, RevokedSigned: []byte("signed")})
		case PublicInternalSandboxTokenSignPath:
			_ = json.NewEncoder(w).Encode(SandboxTokenSignResponse{Token: "avmst_" + nodeID, KeyID: 1<<30 | 3})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	return tokenForwardServer(t, ca, nodeID, JoinRoleIngress, h).URL
}

// refusedTotal is the node rule's refusals by every reason.
func refusedTotal() int64 {
	var n int64
	cellGenerationNodeRefused.Do(func(kv expvar.KeyValue) {
		if v, ok := kv.Value.(interface{ Value() int64 }); ok {
			n += v.Value()
		}
	})
	return n
}

// The gateway calls skip the cell generation rule, by their path. A
// gateway holds no Raft state and stamps no id, so under the rule a node
// that had confirmed an id refused every gateway answer: its sandboxes got
// no token signed (#2197), and a node that had read no revoked list before
// refused every API token. Whatever id a gateway's answer carries, or none,
// the node takes it, names no id to the gateway, counts no refusal and
// arms no hold; a gateway's 503 still passes the call to the next one.
func TestGatewayCallsSkipTheCellGenerationRule(t *testing.T) {
	a, b, w := genID('a'), genID('b'), genID('f')
	cases := []struct {
		name  string
		rec   CellGenerationRecord
		stamp string
		busy  bool // a gateway that answers 503 first, stamped with b
	}{
		{"no id confirmed", CellGenerationRecord{}, "", false},
		{"an id confirmed", CellGenerationRecord{ID: a}, "", false},
		{"an answer stamped with an id the node held before", CellGenerationRecord{ID: a, Recent: []string{w}}, w, false},
		{"an answer stamped with another id", CellGenerationRecord{ID: a}, b, false},
		{"a stamped 503, then a good gateway", CellGenerationRecord{ID: a}, "", true},
	}
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			good := &cellGenGateway{stamp: tc.stamp}
			members := []Member{gw("gw-good", good.serve(t, ca, "gw-good"))}
			busy := &cellGenGateway{stamp: b}
			busy.status.Store(http.StatusServiceUnavailable)
			if tc.busy {
				// First in the list, so the call meets it before the good one.
				members = append([]Member{gw("gw-busy", busy.serve(t, ca, "gw-busy"))}, members...)
			}
			node := signingAgent(base, members...)
			node.cellGen = &nodeCellGeneration{rec: tc.rec}
			// gatewayMembers shuffles: with a busy gateway, ask until the
			// busy one was asked first at least once.
			refused := refusedTotal()
			for i := 0; i < 20; i++ {
				got, err := node.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{})
				if err != nil || got.Generation != 3 || string(got.Entries[0]) != "gw-good" || len(got.Revoked) != 1 {
					t.Fatalf("feed = %+v, %v", got, err)
				}
				resp, err := node.SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)})
				if err != nil || resp.Token != "avmst_gw-good" {
					t.Fatalf("sign = %+v, %v", resp, err)
				}
				if !tc.busy || busy.calls.Load() > 0 {
					break
				}
			}
			if tc.busy && busy.calls.Load() == 0 {
				t.Fatal("the busy gateway was never asked")
			}
			if n := refusedTotal() - refused; n != 0 {
				t.Fatalf("the node rule counted %d refusals of gateway answers", n)
			}
			if node.cellGen.unconfirmed.Load() {
				t.Fatal("a gateway's answer armed the hold")
			}
			if good.seen.Load()+busy.seen.Load() != 0 {
				t.Fatal("a gateway call named the node's id: the rule is off on this path, both ways")
			}
		})
	}
}

// Run 1's order (the BYOC lab, #2197 follow-up): the worker confirms the
// cell's id before any gateway can answer (a gateway's signer waits for the
// cell for its first seconds, and answers 503 meanwhile). Once a gateway
// is ready, the worker's next read takes the signed list and the gateway
// signs for it, with no restart. Under the rule both stayed refused for
// good.
func TestGatewayFeedAfterTheIdIsConfirmed(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	g := &cellGenGateway{}
	g.status.Store(http.StatusServiceUnavailable)
	node := signingAgent(base, gw("gw-1", g.serve(t, ca, "gw-1")))
	node.cellGen = &nodeCellGeneration{rec: CellGenerationRecord{ID: genID('a')}}

	if _, err := node.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{}); !isStatus(err, http.StatusServiceUnavailable) {
		t.Fatalf("a gateway still waiting for the cell: %v", err)
	}
	g.status.Store(0)
	got, err := node.FetchGatewayKeysFromGateways(ctx, GatewayKeysAsk{})
	if err != nil || len(got.Revoked) != 1 || len(got.RevokedSigned) == 0 {
		t.Fatalf("the first read once the gateway is ready = %+v, %v", got, err)
	}
	if resp, err := node.SignSandboxTokenAtGateway(ctx, SandboxTokenSignRequest{Claims: json.RawMessage(`{}`)}); err != nil || resp.Token != "avmst_gw-1" {
		t.Fatalf("sign = %+v, %v", resp, err)
	}
}

// Every other peer call keeps the node rule: it goes to a server, and an
// answer with no id, to a node that holds one, is an obsolete server's and
// is not taken. The gateway calls' exemption is by path, so it never
// reaches these.
func TestServerCallsKeepTheCellGenerationRule(t *testing.T) {
	a := genID('a')
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	type call func(node *Agent, m Member) error
	calls := []struct {
		name string
		do   call
	}{
		{"a server-only call", func(node *Agent, m Member) error {
			var out map[string]any
			return node.tryServerMember(ctx, m, http.MethodGet, "/v1/cluster/internal/x", nil, &out)
		}},
		{"a control-plane call", func(node *Agent, m Member) error {
			var out map[string]any
			return node.tryControlPlaneMember(ctx, m, http.MethodGet, "/v1/cluster/x", "/v1/cluster/internal/x", nil, &out)
		}},
		{"the capacity push", func(node *Agent, m Member) error {
			_, err := node.sendCapacityPush(ctx, m, CapacityPush{})
			return err
		}},
	}
	for _, c := range calls {
		for _, stamp := range []string{"", a} {
			name := c.name + ", unstamped"
			if stamp != "" {
				name = c.name + ", stamped with the node's id"
			}
			t.Run(name, func(t *testing.T) {
				var seen atomic.Value
				h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					seen.Store(r.Header.Get(HeaderCellGenerationSeen))
					if stamp != "" {
						w.Header().Set(HeaderCellGeneration, stamp)
					}
					_, _ = w.Write([]byte("{}"))
				})
				srv := Member{NodeID: "srv-1", InternalURL: tokenForwardServer(t, ca, "srv-1", JoinRoleServer, h).URL, Alive: true, Role: JoinRoleServer}
				node := signingAgent(base, srv)
				node.cellGen = &nodeCellGeneration{rec: CellGenerationRecord{ID: a}}
				before := expvarMapValue(cellGenerationNodeRefused, "no_header")
				err := c.do(node, srv)
				if got, _ := seen.Load().(string); got != cellGenerationSeenValue(a) {
					t.Fatalf("the call named %q, want the node's id", got)
				}
				if stamp != "" {
					if err != nil {
						t.Fatalf("an answer under the node's id: %v", err)
					}
					return
				}
				if !errors.Is(err, errCellGenerationAnswerNotTaken) || expvarMapValue(cellGenerationNodeRefused, "no_header") != before+1 {
					t.Fatalf("an unstamped answer: %v (no_header counted %d)", err, expvarMapValue(cellGenerationNodeRefused, "no_header")-before)
				}
			})
		}
	}
}
