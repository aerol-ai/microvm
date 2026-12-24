package cluster

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// remoteCallAgent is a remote-mode agent whose link view names servers and
// whose calls to them go to rt. No servers: the view a gateway has once
// its last session to the cell ended.
func remoteCallAgent(rt roundTripperFunc, servers ...string) *Agent {
	l := &agentLink{}
	if len(servers) > 0 {
		info := LinkInfo{LeaderID: servers[0]}
		for _, id := range servers {
			info.Servers = append(info.Servers, LinkMember{NodeID: id, Role: config.NodeRoleServer})
		}
		l.info.Store(&info)
	}
	return &Agent{
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		nodeID:         "w-self",
		internalClient: &http.Client{Transport: rt},
		gossip:         &gossipNode{memberIndex: newGossipMemberIndex()},
		link:           l,
	}
}

// callsLinkNode reports whether r goes to nodeID's link address.
func callsLinkNode(r *http.Request, nodeID string) bool {
	return strings.HasPrefix(r.URL.Host, hex.EncodeToString([]byte(nodeID)))
}

func statusReply(r *http.Request, code int) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("busy")), Request: r}
}

func dialRefused() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
}

// Phase 3 item 4: a remote-mode call that reached no node of the control
// cell is ErrOrchestratorUnreachable (503 orchestrator_unreachable). One
// that may have reached a cell node keeps its own error: a 503 there is
// the cell's own answer (an election), and a lost reply may have run, so
// a create with no name must not be sent again. A flat cluster is
// unchanged.
func TestControlPlaneCallThatReachedNoCellNode(t *testing.T) {
	for _, tc := range []struct {
		name            string
		agent           func() *Agent
		wantUnreachable bool
		wantDial        bool // the dial error stays in the chain
	}{
		{name: "flat cluster with no server in view", agent: func() *Agent {
			return &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil)), gossip: &gossipNode{memberIndex: newGossipMemberIndex()}}
		}},
		{name: "remote gateway with no cell node in view", wantUnreachable: true, agent: func() *Agent {
			return remoteCallAgent(nil)
		}},
		{name: "remote: every try failed before a byte left", wantUnreachable: true, wantDial: true, agent: func() *Agent {
			return remoteCallAgent(func(*http.Request) (*http.Response, error) { return nil, dialRefused() }, "orch-1", "orch-2")
		}},
		{name: "remote: the cell answered 503", agent: func() *Agent {
			return remoteCallAgent(func(r *http.Request) (*http.Response, error) {
				return statusReply(r, http.StatusServiceUnavailable), nil
			}, "orch-1")
		}},
		{name: "remote: one node refused the dial, one answered 503", agent: func() *Agent {
			return remoteCallAgent(func(r *http.Request) (*http.Response, error) {
				if callsLinkNode(r, "orch-1") {
					return nil, dialRefused()
				}
				return statusReply(r, http.StatusServiceUnavailable), nil
			}, "orch-1", "orch-2")
		}},
		{name: "remote: the reply was lost after the call left", agent: func() *Agent {
			return remoteCallAgent(func(*http.Request) (*http.Response, error) { return nil, io.ErrUnexpectedEOF }, "orch-1")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := tc.agent()
			// The order of the nodes is shuffled per call: enough calls
			// try each first.
			for range 8 {
				err := a.doControlPlaneJSON(context.Background(), http.MethodPost, PublicInternalApplyPath, PublicInternalApplyPath, map[string]int{"i": 1}, nil)
				if err == nil {
					t.Fatal("call succeeded, want an error")
				}
				if got := errors.Is(err, ErrOrchestratorUnreachable); got != tc.wantUnreachable {
					t.Fatalf("errors.Is(%v, ErrOrchestratorUnreachable) = %v, want %v", err, got, tc.wantUnreachable)
				}
				var op *net.OpError
				if tc.wantDial && !errors.As(err, &op) {
					t.Fatalf("err = %v, want the dial error kept in the chain", err)
				}
			}
		})
	}
}

// CellLink is /health's cluster_link and the gauge's source. A worker's
// link is up while its calls to the cell succeed; a gateway's while it
// holds a session and knows the leader. A flat node has none.
func TestCellLinkReportsTheLink(t *testing.T) {
	grace := 2 * time.Second
	worker := func(contact time.Time) *Agent {
		a := remoteCallAgent(nil, "orch-1")
		a.cfg.ReadyLeaderGrace = grace
		a.contact.record(contact)
		return a
	}
	for _, tc := range []struct {
		name   string
		agent  *Agent
		wantOK bool
		want   CellLink
	}{
		{name: "flat node", agent: &Agent{}},
		{name: "nil agent"},
		{name: "worker, recent contact", agent: worker(time.Now()), wantOK: true,
			want: CellLink{Up: true, LeaderID: "orch-1"}},
		{name: "worker, contact older than the grace", agent: worker(time.Now().Add(-2 * grace)), wantOK: true,
			want: CellLink{LeaderID: "orch-1"}},
		{name: "worker, never reached the cell", agent: worker(time.Time{}), wantOK: true,
			want: CellLink{LeaderID: "orch-1"}},
		{name: "gateway with no session", wantOK: true,
			agent: &Agent{link: &agentLink{client: &LinkClient{reg: &linkRegistry{}, infos: &linkInfoBook{}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.agent.CellLink()
			if ok != tc.wantOK {
				t.Fatalf("CellLink ok = %v, want %v", ok, tc.wantOK)
			}
			// A link seen down notes when; an up one, or none, has no time.
			if down := ok && !got.Up; got.DownSince.IsZero() == down {
				t.Fatalf("CellLink DownSince = %v with up %v", got.DownSince, got.Up)
			}
			got.LastContact, got.DownSince = time.Time{}, time.Time{}
			if got != tc.want {
				t.Fatalf("CellLink = %+v, want %+v", got, tc.want)
			}
		})
	}
	// The default grace applies when none is set.
	a := remoteCallAgent(nil, "orch-1")
	a.contact.record(time.Now().Add(-config.DefaultReadyLeaderGrace / 2))
	if st, _ := a.CellLink(); !st.Up {
		t.Fatalf("contact inside the default grace: CellLink = %+v, want up", st)
	}
}

// aerolvm_cluster_cell_link_up{key=<cell>} follows the link, keyed by
// SB_CELL_ID (1 when unset).
func TestCellLinkGauge(t *testing.T) {
	old := cellLinkEvery
	cellLinkEvery = 5 * time.Millisecond
	t.Cleanup(func() { cellLinkEvery = old })
	for _, tc := range []struct {
		name   string
		cellID int
		key    string
	}{
		{name: "cell id set", cellID: 7, key: "7"},
		{name: "cell id unset", key: "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := remoteCallAgent(nil, "orch-1")
			a.cfg.CellID = tc.cellID
			a.cfg.ReadyLeaderGrace = time.Hour
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				a.watchCellLink(ctx, a.link)
			}()
			defer func() { cancel(); <-done }()
			gauge := func() string {
				if v := cellLinkUp.Get(tc.key); v != nil {
					return v.String()
				}
				return ""
			}
			waitForFeed(t, "the gauge to read down", func() bool { return gauge() == "0" })
			a.contact.record(time.Now())
			waitForFeed(t, "the gauge to read up", func() bool { return gauge() == "1" })
		})
	}
}

// A remote gateway is ready only once its placement feed has loaded
// (service.Ready). The latch stays set when the control plane stops
// answering: losing the cell later must not take the gateway out of
// rotation.
func TestPlacementFeedStateLatchesTheFirstLoad(t *testing.T) {
	if running, loaded := (&Agent{}).PlacementFeedState(); running || loaded {
		t.Fatalf("no feed: PlacementFeedState = %v, %v, want false, false", running, loaded)
	}
	oldMin := feedBackoffMin
	feedBackoffMin = 20 * time.Millisecond
	defer func() { feedBackoffMin = oldMin }()

	srv, cleanup := newTestCluster(t, "srv-feed-latch", true, nil)
	defer cleanup()
	waitForLeader(t, srv, 10*time.Second)
	if err := srv.applyCommand(context.Background(), placeAt("sb1", "w1", "10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	var offline atomic.Bool
	offline.Store(true)
	agent := newAgentControlPlaneHarness(t, feedControlPlane(srv, nil, &offline), Member{NodeID: "worker-self", Alive: true, Role: config.NodeRoleWorker})
	agent.cfg.IngressProxyRouting = true
	agent.startPlacementFeed()
	defer agent.stopPlacementFeed()

	time.Sleep(5 * feedBackoffMin)
	if running, loaded := agent.PlacementFeedState(); !running || loaded {
		t.Fatalf("control plane never answered: PlacementFeedState = %v, %v, want true, false", running, loaded)
	}
	offline.Store(false)
	waitForFeed(t, "the first load", func() bool { _, loaded := agent.PlacementFeedState(); return loaded })
	offline.Store(true)
	agent.feed.mu.Lock()
	agent.feed.synced = false // as a resnapshot answer does
	agent.feed.mu.Unlock()
	time.Sleep(5 * feedBackoffMin)
	if _, loaded := agent.PlacementFeedState(); !loaded {
		t.Fatal("the feed forgot its first load when the control plane stopped answering")
	}
}

// Phase 3 item 4 through the real link: the cell goes away, and the
// gateway and the worker behind it get ErrOrchestratorUnreachable for a
// call that needs it, while their link state shows the cut and keeps the
// last contact.
func TestRemoteCutAnswersOrchestratorUnreachable(t *testing.T) {
	rc := startRemoteCell(t, http.NotFoundHandler())
	for _, a := range []*Agent{rc.gw, rc.w} {
		// The lab's cell answers every call with its stub body: a call
		// that reaches it succeeds and records the contact.
		if _, err := a.OwnerOf("sb-cut-none"); err != nil {
			t.Fatalf("%s before the cut: OwnerOf err = %v, want the cell's answer", a.nodeID, err)
		}
	}
	before, ok := rc.gw.CellLink()
	if !ok || !before.Up || before.LinkedCellNodes != 1 || before.LeaderID != "orch-1" || before.LastContact.IsZero() {
		t.Fatalf("gateway before the cut: CellLink = %+v, %v, want up, 1 node, leader orch-1, a contact", before, ok)
	}
	if st, _ := rc.w.CellLink(); !st.Up || st.LinkedCellNodes != 0 {
		t.Fatalf("worker before the cut: CellLink = %+v, want up with no session of its own", st)
	}

	rc.cut()
	linkWaitLong(t, "the gateway to lose its session", func() bool {
		st, _ := rc.gw.CellLink()
		return st.LinkedCellNodes == 0
	})
	for _, a := range []*Agent{rc.gw, rc.w} {
		if _, err := a.OwnerOf("sb-cut-none"); !errors.Is(err, ErrOrchestratorUnreachable) {
			t.Fatalf("%s in the cut: OwnerOf err = %v, want ErrOrchestratorUnreachable", a.nodeID, err)
		}
	}
	after, _ := rc.gw.CellLink()
	if after.Up || after.LastContact.IsZero() || after.LastContact.Before(before.LastContact) {
		t.Fatalf("gateway in the cut: CellLink = %+v, want down with the contact from before the cut kept", after)
	}
}
