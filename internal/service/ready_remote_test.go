package service

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// remoteLinkCluster is a remote-mode node's cluster client: a fixed
// control-plane contact (counting the probes Ready sends), link state and
// placement feed state.
type remoteLinkCluster struct {
	*cluster.Noop
	contact                 cluster.ControlPlaneContact
	link                    cluster.CellLink
	linkOK                  bool
	feedRunning, feedLoaded bool
	probes                  *atomic.Int32
}

func (c remoteLinkCluster) ControlPlaneContact(context.Context) cluster.ControlPlaneContact {
	c.probes.Add(1)
	return c.contact
}

func (c remoteLinkCluster) CellLink() (cluster.CellLink, bool) { return c.link, c.linkOK }

func (c remoteLinkCluster) PlacementFeedState() (bool, bool) { return c.feedRunning, c.feedLoaded }

// Phase 3 item 4: a remote-mode node is ready once it has reached its cell
// since it started and, on a gateway that runs the placement feed, once the
// feed has loaded. Losing the cell after that keeps it ready: it serves
// calls on running sandboxes through the cut. A flat cluster keeps the 10 s
// rule.
func TestServiceReadyRemote(t *testing.T) {
	noop := func() *cluster.Noop { return cluster.NewNoop("n1", "http://127.0.0.1:1", "127.0.0.1") }
	for _, tc := range []struct {
		name       string
		flat       bool
		role       string
		build      func(now time.Time) remoteLinkCluster
		grace      time.Duration
		emptyRoot  bool // SB_GATEWAY_ROOT_FILE is set, and its mount is empty (#2467)
		wantErr    string
		wantProbes int32
	}{
		{name: "gateway an hour into a cut", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-time.Hour)}, linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		{name: "worker an hour into a cut", role: config.NodeRoleWorker,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-time.Hour)}, linkOK: true}
			}},
		{name: "never reached the cell", role: config.NodeRoleIngress, wantProbes: 1,
			build: func(time.Time) remoteLinkCluster {
				return remoteLinkCluster{contact: cluster.ControlPlaneContact{Member: true}, linkOK: true, feedRunning: true, feedLoaded: true}
			},
			wantErr: "has not reached its control cell since it started"},
		{name: "first contact found by the probe", role: config.NodeRoleWorker, wantProbes: 1,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{contact: cluster.ControlPlaneContact{Member: true, Last: now}, linkOK: true}
			}},
		{name: "gateway whose feed has not loaded", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{Up: true, LastContact: now}, linkOK: true, feedRunning: true}
			},
			wantErr: "the placement feed has not loaded yet"},
		{name: "gateway without a feed", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now}, linkOK: true}
			}},
		{name: "worker with an unloaded feed", role: config.NodeRoleWorker,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now}, linkOK: true, feedRunning: true}
			}},
		{name: "flat gateway with the same old contact", flat: true, role: config.NodeRoleIngress, wantProbes: 1,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{contact: cluster.ControlPlaneContact{Member: true, Last: now.Add(-time.Hour)},
					link: cluster.CellLink{LastContact: now.Add(-time.Hour)}, linkOK: true, feedRunning: true, feedLoaded: true}
			},
			wantErr: "no contact with the control plane for 1h0m0s"},
		// The gossiped link state (PR B): a gateway alone without its link
		// leaves the load balancer once the grace ends.
		{name: "gateway alone without its link past the grace", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-11 * time.Second),
					DownSince: now.Add(-11 * time.Second), LinkedPeers: 2}, linkOK: true, feedRunning: true, feedLoaded: true}
			},
			wantErr: "lost its control cell link 11s ago (more than 10s) while 2 other gateway(s) hold theirs"},
		{name: "gateway alone without its link inside the grace", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-9 * time.Second),
					DownSince: now.Add(-9 * time.Second), LinkedPeers: 2}, linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		{name: "gateway alone, inside a set grace", role: config.NodeRoleIngress, grace: 30 * time.Second,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-20 * time.Second),
					DownSince: now.Add(-20 * time.Second), LinkedPeers: 1}, linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		{name: "gateway alone, past a set grace above the floor", role: config.NodeRoleIngress, grace: 12 * time.Second,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-13 * time.Second),
					DownSince: now.Add(-13 * time.Second), LinkedPeers: 1}, linkOK: true, feedRunning: true, feedLoaded: true}
			},
			wantErr: "(more than 12s) while 1 other gateway(s) hold theirs"},
		// P3-R3-4: a grace under CellLinkLoneGraceMin is raised to it for
		// this rule. In a full cut a peer can still say "cl" about 9 s in,
		// so 5 s in is no proof this gateway is alone.
		{name: "gateway with a 1s grace, a peer still linked 5s in", role: config.NodeRoleIngress, grace: time.Second,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-5 * time.Second),
					DownSince: now.Add(-5 * time.Second), LinkedPeers: 1}, linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		{name: "gateway with a 1s grace, alone past the floor", role: config.NodeRoleIngress, grace: time.Second,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-11 * time.Second),
					DownSince: now.Add(-11 * time.Second), LinkedPeers: 1}, linkOK: true, feedRunning: true, feedLoaded: true}
			},
			wantErr: "(more than 10s) while 1 other gateway(s) hold theirs"},
		{name: "every gateway without its link", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-time.Hour),
					DownSince: now.Add(-time.Hour)}, linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		{name: "link back, a stale peer count", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{Up: true, LastContact: now,
					DownSince: now.Add(-time.Hour), LinkedPeers: 1}, linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		{name: "a peer is linked, no down time noted", role: config.NodeRoleIngress,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{LastContact: now.Add(-time.Hour), LinkedPeers: 1},
					linkOK: true, feedRunning: true, feedLoaded: true}
			}},
		// #2467: a new cell's worker is not ready before it pins the
		// gateways' root; a gateway does not wait for it.
		{name: "worker whose root mount is empty", role: config.NodeRoleWorker, emptyRoot: true,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{Up: true, LastContact: now}, linkOK: true}
			},
			wantErr: "this worker pins no gateway root yet"},
		{name: "gateway whose root mount is empty", role: config.NodeRoleIngress, emptyRoot: true,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{link: cluster.CellLink{Up: true, LastContact: now}, linkOK: true}
			}},
		{name: "flat gateway with a lone lost link", flat: true, role: config.NodeRoleIngress, wantProbes: 1,
			build: func(now time.Time) remoteLinkCluster {
				return remoteLinkCluster{contact: cluster.ControlPlaneContact{Member: true, Last: now},
					link: cluster.CellLink{DownSince: now.Add(-time.Hour), LinkedPeers: 3}, linkOK: true}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{}})
			svc.cfg.EnableCluster = true
			svc.cfg.ClusterOrchestratorRemote = !tc.flat
			svc.cfg.NodeRole = tc.role
			svc.cfg.ReadyLeaderGrace = tc.grace
			if tc.emptyRoot {
				svc.cfg.GatewayRootFile = filepath.Join(t.TempDir(), "roots")
				if err := os.WriteFile(svc.cfg.GatewayRootFile, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			c := tc.build(time.Now())
			c.Noop = noop()
			c.probes = new(atomic.Int32)
			svc.AttachCluster(c)
			err := svc.Ready(context.Background())
			if got := c.probes.Load(); got != tc.wantProbes {
				t.Fatalf("Ready sent %d probes, want %d", got, tc.wantProbes)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Ready = %v, want ready", err)
				}
				return
			}
			if !errors.Is(err, ErrNotReady) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Ready = %v, want ErrNotReady with %q", err, tc.wantErr)
			}
		})
	}
}

// /health reports a remote-mode node's link in cluster_link and never
// changes its status for it: liveness keeps passing through a cut. Other
// nodes have no cluster_link.
func TestHealthReportsTheCellLink(t *testing.T) {
	noop := func() *cluster.Noop { return cluster.NewNoop("n1", "http://127.0.0.1:1", "127.0.0.1") }
	for _, tc := range []struct {
		name   string
		client func(now time.Time) cluster.Client
		want   *models.ClusterLinkStatus
		// wantJSON is the public answer: /health needs no token, so it
		// says only up or down (review of #1980, P3-4).
		wantJSON string
	}{
		{name: "flat cluster", client: func(time.Time) cluster.Client { return noop() }},
		{name: "cluster client that is not remote", client: func(time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32)}
		}},
		{name: "link up", client: func(now time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32), linkOK: true,
				link: cluster.CellLink{Up: true, LinkedCellNodes: 2, LeaderID: "orch-1", LastContact: now.Add(-3 * time.Second)}}
		}, want: &models.ClusterLinkStatus{State: "up"}, wantJSON: `{"state":"up"}`},
		{name: "link down for 90 s", client: func(now time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32), linkOK: true,
				link: cluster.CellLink{LeaderID: "orch-1", LastContact: now.Add(-90 * time.Second)}}
		}, want: &models.ClusterLinkStatus{State: "down"}, wantJSON: `{"state":"down"}`},
		{name: "never reached the cell", client: func(time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32), linkOK: true}
		}, want: &models.ClusterLinkStatus{State: "down"}, wantJSON: `{"state":"down"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{}})
			svc.cfg.EnableCluster = true
			svc.AttachCluster(noop())
			base, err := svc.Health(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			svc.AttachCluster(tc.client(time.Now()))
			got, err := svc.Health(context.Background())
			if err != nil {
				t.Fatalf("Health = %v, want no error: a cut never fails liveness", err)
			}
			if got.Status != base.Status {
				t.Fatalf("Health status = %q, want %q as without a link", got.Status, base.Status)
			}
			if tc.want == nil {
				if got.ClusterLink != nil {
					t.Fatalf("cluster_link = %+v, want none", got.ClusterLink)
				}
				return
			}
			if got.ClusterLink == nil {
				t.Fatal("cluster_link missing")
			}
			if *got.ClusterLink != *tc.want {
				t.Fatalf("cluster_link = %+v, want %+v", *got.ClusterLink, *tc.want)
			}
			raw, err := json.Marshal(got.ClusterLink)
			if err != nil || string(raw) != tc.wantJSON {
				t.Fatalf("cluster_link on the wire = %s (%v), want %s", raw, err, tc.wantJSON)
			}
		})
	}
}

// edgeReportCluster is a gateway that sends the edge state report.
type edgeReportCluster struct {
	*cluster.Noop
	st models.EdgeReportStatus
	ok bool
}

func (c edgeReportCluster) EdgeReport() (models.EdgeReportStatus, bool) { return c.st, c.ok }

// /health shows what the cell made of the edge state report on a gateway
// that sends it, as a state, a code and a digest, and never changes the
// status for it (#2268). Any other node has no edge_report.
func TestHealthReportsTheEdgeReport(t *testing.T) {
	noop := func() *cluster.Noop { return cluster.NewNoop("n1", "http://127.0.0.1:1", "127.0.0.1") }
	for _, tc := range []struct {
		name     string
		client   cluster.Client
		wantJSON string
	}{
		{name: "flat cluster", client: noop()},
		{name: "a gateway that sends none", client: edgeReportCluster{Noop: noop()}},
		{name: "waiting", client: edgeReportCluster{Noop: noop(), ok: true, st: models.EdgeReportStatus{State: "waiting"}}, wantJSON: `{"state":"waiting"}`},
		{name: "refused", client: edgeReportCluster{Noop: noop(), ok: true, st: models.EdgeReportStatus{State: "refused", Code: "invalid_report", Report: "0123456789abcdef"}},
			wantJSON: `{"state":"refused","code":"invalid_report","report":"0123456789abcdef"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{}})
			svc.cfg.EnableCluster = true
			svc.AttachCluster(noop())
			base, err := svc.Health(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			svc.AttachCluster(tc.client)
			got, err := svc.Health(context.Background())
			if err != nil || got.Status != base.Status {
				t.Fatalf("Health = %q, %v; want %q as without a report", got.Status, err, base.Status)
			}
			raw, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				EdgeReport json.RawMessage `json:"edge_report"`
			}
			if err := json.Unmarshal(raw, &wire); err != nil {
				t.Fatal(err)
			}
			if string(wire.EdgeReport) != tc.wantJSON {
				t.Fatalf("edge_report on the wire = %s, want %s", wire.EdgeReport, tc.wantJSON)
			}
		})
	}
}
