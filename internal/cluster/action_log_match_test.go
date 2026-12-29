package cluster

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
)

// A node asks a gateway, never a peer that only gossips the role, about
// its commands' calls. A gateway with no index (503) is passed over, an
// oversized question is not sent, and with no gateway the node is told so.
func TestMatchActionLogCalls(t *testing.T) {
	ca, base := tokenForwardCA(t)
	var calls atomic.Int32
	busyURL := gatewayPeer(t, ca, "gw-busy", JoinRoleIngress, http.StatusServiceUnavailable, &calls)
	goodURL := gatewayPeer(t, ca, "gw-good", JoinRoleIngress, 0, &calls)
	workerURL := gatewayPeer(t, ca, "wkr-other", JoinRoleWorker, 0, &calls)
	ctx := context.Background()
	q := []ActionLogMatchQuery{{CallID: "call-a", Route: "POST /v1/cluster/nodes/{id}/move", ReceivedUnixMilli: 1}, {CallID: "call-b"}}

	a := signingAgent(base, gw("gw-busy", busyURL), gw("gw-good", goodURL))
	for range 6 {
		got, err := a.MatchActionLogCalls(ctx, q)
		if err != nil || len(got) != 2 || got[0].CallID != "call-a@gw-good" || got[1].Seq != 2 || got[0].State != ActionLogMatchFound {
			t.Fatalf("match = %+v, %v", got, err)
		}
	}
	if _, err := signingAgent(base, gw("wkr-other", workerURL)).MatchActionLogCalls(ctx, q); !errors.Is(err, ErrPeerCertNotGateway) {
		t.Fatalf("a worker that gossips the role answered: %v", err)
	}
	if _, err := signingAgent(base).MatchActionLogCalls(ctx, q); !errors.Is(err, ErrNoGateway) {
		t.Fatalf("no gateway: %v", err)
	}
	before := calls.Load()
	if _, err := a.MatchActionLogCalls(ctx, make([]ActionLogMatchQuery, ActionLogMatchMax+1)); !errors.Is(err, ErrActionLogMatchTooMany) || calls.Load() != before {
		t.Fatalf("an oversized question: %v (%d calls)", err, calls.Load()-before)
	}
}

// CommandCallsStamped is the R2a gate as a node reads it; nil reads no.
func TestCommandCallsStamped(t *testing.T) {
	var none *Agent
	if none.CommandCallsStamped() {
		t.Fatal("a nil agent reads the cell as stamping its commands")
	}
}
