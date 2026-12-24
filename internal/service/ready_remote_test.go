package service

import (
	"context"
	"errors"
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _, _ := newServiceRuntimeHarness(t, &recordingRuntime{managed: map[string]*models.SandboxRuntimeState{}})
			svc.cfg.EnableCluster = true
			svc.cfg.ClusterOrchestratorRemote = !tc.flat
			svc.cfg.NodeRole = tc.role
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
	seconds := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		name   string
		client func(now time.Time) cluster.Client
		want   *models.ClusterLinkStatus
	}{
		{name: "flat cluster", client: func(time.Time) cluster.Client { return noop() }},
		{name: "cluster client that is not remote", client: func(time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32)}
		}},
		{name: "link up", client: func(now time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32), linkOK: true,
				link: cluster.CellLink{Up: true, LinkedCellNodes: 2, LeaderID: "orch-1", LastContact: now.Add(-3 * time.Second)}}
		}, want: &models.ClusterLinkStatus{State: "up", LinkedCellNodes: 2, LeaderKnown: true, SecondsSinceContact: seconds(3)}},
		{name: "link down for 90 s", client: func(now time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32), linkOK: true,
				link: cluster.CellLink{LastContact: now.Add(-90 * time.Second)}}
		}, want: &models.ClusterLinkStatus{State: "down", SecondsSinceContact: seconds(90)}},
		{name: "never reached the cell", client: func(time.Time) cluster.Client {
			return remoteLinkCluster{Noop: noop(), probes: new(atomic.Int32), linkOK: true}
		}, want: &models.ClusterLinkStatus{State: "down"}},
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
			link := *got.ClusterLink
			if (link.SecondsSinceContact == nil) != (tc.want.SecondsSinceContact == nil) {
				t.Fatalf("seconds_since_contact = %v, want %v", link.SecondsSinceContact, tc.want.SecondsSinceContact)
			}
			if link.SecondsSinceContact != nil {
				// One second of slack for a slow run.
				if d := *link.SecondsSinceContact - *tc.want.SecondsSinceContact; d < 0 || d > 1 {
					t.Fatalf("seconds_since_contact = %d, want %d", *link.SecondsSinceContact, *tc.want.SecondsSinceContact)
				}
			}
			link.SecondsSinceContact, tc.want.SecondsSinceContact = nil, nil
			if link != *tc.want {
				t.Fatalf("cluster_link = %+v, want %+v", link, *tc.want)
			}
		})
	}
}
