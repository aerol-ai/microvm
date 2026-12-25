package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"sync/atomic"
	"testing"
)

// gatewayKeysServer answers the gateway-keys route as a server would: the
// feed with rec, and a write with status (200 echoes the write).
func gatewayKeysServer(t *testing.T, ca *ClusterCA, nodeID, role string, rec GatewayKeys, status int, writes *atomic.Int32) string {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != PublicInternalGatewayKeysPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(rec)
			return
		}
		writes.Add(1)
		var in GatewayKeys
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if status != http.StatusOK {
			http.Error(w, "refused", status)
			return
		}
		_ = json.NewEncoder(w).Encode(in)
	})
	return tokenForwardServer(t, ca, nodeID, role, h).URL
}

// A gateway publishes to, and a node reads from, only servers that prove
// their role. A refusal keeps its meaning across the hop, so the gateway
// can tell "read your Secret again" (409) from "this cell takes none"
// (404) and "malformed" (400); a follower's 503 moves on to the next.
func TestGatewayKeysAgentCalls(t *testing.T) {
	ca, base := tokenForwardCA(t)
	ctx := context.Background()
	want := GatewayKeys{Generation: 4, Entries: [][]byte{[]byte("a"), []byte("b")}}

	var workerWrites, leaderWrites atomic.Int32
	worker := gatewayKeysServer(t, ca, "wkr-other", JoinRoleWorker, GatewayKeys{Generation: 99, Entries: [][]byte{[]byte("evil")}}, http.StatusOK, &workerWrites)
	follower := gatewayKeysServer(t, ca, "srv-2", JoinRoleServer, want, http.StatusServiceUnavailable, new(atomic.Int32))
	leader := gatewayKeysServer(t, ca, "srv-1", JoinRoleServer, want, http.StatusOK, &leaderWrites)
	a := signingAgent(base,
		Member{NodeID: "wkr-other", InternalURL: worker, Alive: true, Role: "server"},
		Member{NodeID: "srv-2", InternalURL: follower, Alive: true, Role: "server"},
		Member{NodeID: "srv-1", InternalURL: leader, Alive: true, Role: "server"},
	)
	got, err := a.PublishGatewayKeys(ctx, want)
	if err != nil || !reflect.DeepEqual(got, want) || leaderWrites.Load() != 1 {
		t.Fatalf("publish = %+v %v (leader took %d)", got, err, leaderWrites.Load())
	}
	if workerWrites.Load() != 0 {
		t.Fatal("a worker's certificate took a write")
	}
	feed, err := a.FetchGatewayKeys(ctx)
	if err != nil || feed.Generation != 4 {
		t.Fatalf("feed = %+v %v, want a server's", feed, err)
	}

	for _, tc := range []struct {
		status int
		want   error
	}{
		{http.StatusConflict, ErrGatewayKeysStale},
		{http.StatusNotFound, ErrGatewayKeysOff},
		{http.StatusBadRequest, ErrGatewayKeysInvalid},
	} {
		srv := gatewayKeysServer(t, ca, "srv-9", JoinRoleServer, want, tc.status, new(atomic.Int32))
		one := signingAgent(base, Member{NodeID: "srv-9", InternalURL: srv, Alive: true, Role: "server"})
		if _, err := one.PublishGatewayKeys(ctx, want); !errors.Is(err, tc.want) {
			t.Errorf("%d = %v, want %v", tc.status, err, tc.want)
		}
	}
	unavailable := gatewayKeysServer(t, ca, "srv-8", JoinRoleServer, want, http.StatusServiceUnavailable, new(atomic.Int32))
	one := signingAgent(base, Member{NodeID: "srv-8", InternalURL: unavailable, Alive: true, Role: "server"})
	if _, err := one.PublishGatewayKeys(ctx, want); err == nil || errors.Is(err, ErrGatewayKeysStale) || errors.Is(err, ErrGatewayKeysOff) {
		t.Fatalf("every server 503 = %v, want a plain error", err)
	}
	onlyWorker := signingAgent(base, Member{NodeID: "wkr-other", InternalURL: worker, Alive: true, Role: "server"})
	if feed, err := onlyWorker.FetchGatewayKeys(ctx); err == nil {
		t.Fatalf("a worker's certificate served the feed: %+v", feed)
	}
}
