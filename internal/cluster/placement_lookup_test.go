package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// lookupTestAgent is newAgentControlPlaneHarness that also hands back the
// server, so a test can close it and get a real connection error.
func lookupTestAgent(t *testing.T, h http.Handler) (*Agent, *httptest.Server) {
	t.Helper()
	server, internalClient := newNodeBoundForwardServer(t, "worker-self", "server-1", h)
	index := newGossipMemberIndex()
	index.upsert(Member{NodeID: "server-1", APIURL: server.URL, InternalURL: server.URL, Alive: true, Role: config.NodeRoleServer})
	return &Agent{
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		nodeID:         "worker-self",
		internalClient: internalClient,
		gossip:         &gossipNode{memberIndex: index},
	}, server
}

// An agent's placement read can fail in four ways: a timeout, a 5xx, a
// connection error, and a cut (no cell node in view). LookupPlacement must
// return each as an error and keep "not found" for the control plane's 404
// alone (#2054). PlacementOf keeps its old answer, false, for all of them.
func TestAgentLookupPlacementKeepsAFailedReadApartFromAMiss(t *testing.T) {
	const id = "sb-1"
	path := PublicInternalPlacementPath + id
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })

	cases := []struct {
		name      string
		handler   http.HandlerFunc
		closed    bool          // close the server first: a connection error
		noMembers bool          // no control-plane member in view: a cut
		deadline  time.Duration // a short caller deadline: a timeout
		wantFound bool
		wantErr   bool
	}{
		{
			name: "found",
			handler: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(PlacementLookupResponse{
					SandboxID: id,
					Placement: Placement{SandboxID: id, OwnerNodeID: "worker-self", IncarnationID: "inc-1", Version: 7},
				})
			},
			wantFound: true,
		},
		{name: "404 is a miss, not an error", handler: http.NotFound},
		{
			name: "5xx",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "raft read failed", http.StatusServiceUnavailable)
			},
			wantErr: true,
		},
		{
			name:    "500",
			handler: func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) },
			wantErr: true,
		},
		{
			name: "read timeout",
			handler: func(_ http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-release:
				}
			},
			deadline: 100 * time.Millisecond,
			wantErr:  true,
		},
		{name: "connection error", handler: http.NotFound, closed: true, wantErr: true},
		{name: "cut: no cell node in view", handler: http.NotFound, noMembers: true, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent, server := lookupTestAgent(t, tc.handler)
			if tc.closed {
				server.Close()
			}
			if tc.noMembers {
				agent.gossip = &gossipNode{memberIndex: newGossipMemberIndex()}
			}
			ctx := context.Background()
			if tc.deadline > 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, tc.deadline)
				defer cancel()
			}

			p, found, err := LookupPlacement(ctx, agent, id)
			if (err != nil) != tc.wantErr || found != tc.wantFound {
				t.Fatalf("LookupPlacement = (%+v, %v, %v), want found=%v err=%v", p, found, err, tc.wantFound, tc.wantErr)
			}
			if tc.wantFound && (p.IncarnationID != "inc-1" || agent.PlacementVersion() != 7) {
				t.Fatalf("placement = %+v, version seen = %d; want inc-1 and 7", p, agent.PlacementVersion())
			}
			if tc.wantErr && p.SandboxID != "" {
				t.Fatalf("a failed read returned a placement: %+v", p)
			}
			if tc.deadline > 0 {
				return // PlacementOf has no caller deadline to time out on
			}
			if _, ok := agent.PlacementOf(id); ok != tc.wantFound {
				t.Fatalf("PlacementOf found = %v, want %v (its answer must not change)", ok, tc.wantFound)
			}
		})
	}
}

// fsmOnlyClient reads a local FSM copy, like Cluster: no PlacementLookup.
type fsmOnlyClient struct {
	*Noop
	placement Placement
	present   bool
}

func (c fsmOnlyClient) PlacementOf(string) (Placement, bool) { return c.placement, c.present }

// catchingUpClient is a server that restarted and has not caught up yet.
type catchingUpClient struct {
	fsmOnlyClient
	caughtUp bool
}

func (c catchingUpClient) PlacementViewCaughtUp() bool { return c.caughtUp }

// A client without PlacementLookup answers from PlacementOf, whose miss is
// an answer once the server has caught up. A miss before that is
// ErrNotCaughtUp (#2073 review P3-3), and a hit is a hit. A nil client is
// an error, never a miss.
func TestLookupPlacementFallsBackToPlacementOf(t *testing.T) {
	noop := NewNoop("self", "", "")
	if _, found, err := LookupPlacement(context.Background(), noop, "sb"); found || err != nil {
		t.Fatalf("Noop lookup = %v, %v; want a miss with no error", found, err)
	}
	local := fsmOnlyClient{Noop: noop, placement: Placement{SandboxID: "sb", IncarnationID: "inc-1"}, present: true}
	if p, found, err := LookupPlacement(context.Background(), local, "sb"); !found || err != nil || p.IncarnationID != "inc-1" {
		t.Fatalf("FSM lookup = (%+v, %v, %v), want the placement", p, found, err)
	}
	if _, isLookup := Client(local).(PlacementLookup); isLookup {
		t.Fatal("test client must not implement PlacementLookup")
	}
	behind := catchingUpClient{fsmOnlyClient: fsmOnlyClient{Noop: noop}}
	if _, found, err := LookupPlacement(context.Background(), behind, "sb"); found || !errors.Is(err, ErrNotCaughtUp) {
		t.Fatalf("catching-up miss = %v, %v; want ErrNotCaughtUp", found, err)
	}
	behind.placement, behind.present = Placement{SandboxID: "sb", IncarnationID: "inc-2"}, true
	if p, found, err := LookupPlacement(context.Background(), behind, "sb"); !found || err != nil || p.IncarnationID != "inc-2" {
		t.Fatalf("catching-up hit = (%+v, %v, %v), want the placement", p, found, err)
	}
	caughtUp := catchingUpClient{fsmOnlyClient: fsmOnlyClient{Noop: noop}, caughtUp: true}
	if _, found, err := LookupPlacement(context.Background(), caughtUp, "sb"); found || err != nil {
		t.Fatalf("caught-up miss = %v, %v; want a miss with no error", found, err)
	}
	if _, found, err := LookupPlacement(context.Background(), nil, "sb"); found || !errors.Is(err, errNoPlacementClient) {
		t.Fatalf("nil client lookup = %v, %v; want errNoPlacementClient", found, err)
	}
}
