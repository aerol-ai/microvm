package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/pkg/models"
)

// ErrNotReady wraps every reason Ready gives for a node that should not get
// traffic yet. Its text is the reason a readiness probe sees.
var ErrNotReady = errors.New("not ready")

// Ready says whether to send this node traffic (/ready; Kubernetes v2 plan
// C1, the first plan's decision D8). Health says the process is up; a node
// cut off from the control plane is up, and answered /health with 200, so
// load balancers kept sending it requests that failed (TODOS.md, "A
// partitioned node keeps serving").
//
// A single node is its own control plane, so Ready is Health. In cluster
// mode it also needs this node to be part of the control plane (a server
// still in the raft configuration) and to have had proof of a working one
// within ReadyLeaderGrace: the raft leader, a follower that heard from it,
// or an agent whose control-plane calls succeed (cluster.ControlPlaneContact).
// The grace sits above a normal election, so one does not take every node
// out of rotation at once.
func (s *Service) Ready(ctx context.Context) error {
	if _, err := s.Health(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrNotReady, err)
	}
	if !s.ClusterEnabled() {
		return nil
	}
	r, ok := s.Cluster().(cluster.ControlPlaneContactReporter)
	if !ok {
		return nil
	}
	if s.cfg.OrchestratorRemote() {
		return s.readyRemote(ctx, r)
	}
	contact := r.ControlPlaneContact(ctx)
	if !contact.Member {
		return fmt.Errorf("%w: this server is not in the control plane's raft configuration", ErrNotReady)
	}
	grace := s.cfg.ReadyLeaderGrace
	if grace <= 0 {
		grace = config.DefaultReadyLeaderGrace
	}
	if contact.Last.IsZero() {
		return fmt.Errorf("%w: no contact with the control plane yet", ErrNotReady)
	}
	if since := time.Since(contact.Last); since > grace {
		return fmt.Errorf("%w: no contact with the control plane for %s (more than %s)", ErrNotReady, since.Round(time.Second), grace)
	}
	return nil
}

// readyRemote is Ready on a remote-mode gateway or worker
// (SB_CLUSTER_ORCHESTRATOR=remote; plans/managed-sandbox-plane.md Phase 3
// item 4). Such a node keeps serving calls on running sandboxes while its
// control cell is cut off, so losing the cell must not take it out of
// rotation: the 10 s rule above would send every gateway of a data plane
// out together and turn a cut into an outage. It is ready once it has
// reached the cell since it started and, on a gateway that runs the
// placement feed, once the feed has loaded. A node that starts during a
// cut stays not ready until the cell answers: it has nothing to route
// from yet.
func (s *Service) readyRemote(ctx context.Context, r cluster.ControlPlaneContactReporter) error {
	c := s.Cluster()
	reached := false
	if l, ok := c.(cluster.CellLinkReporter); ok {
		if st, ok := l.CellLink(); ok && !st.LastContact.IsZero() {
			reached = true
		}
	}
	// No call has reached the cell yet: ask once (ControlPlaneContact
	// sends at most one probe at a time). Past the first contact no probe
	// is needed, so a cut costs /ready nothing.
	if !reached && r.ControlPlaneContact(ctx).Last.IsZero() {
		return fmt.Errorf("%w: this node has not reached its control cell since it started", ErrNotReady)
	}
	if f, ok := c.(cluster.PlacementFeedReporter); ok && s.cfg.IsIngress() {
		if running, loaded := f.PlacementFeedState(); running && !loaded {
			return fmt.Errorf("%w: the placement feed has not loaded yet", ErrNotReady)
		}
	}
	return nil
}

// cellLinkStatus is /health's cluster_link: nil unless c is a remote-mode
// node. It reads state the link keeps anyway, so a busy probe costs
// nothing, and it never changes the health status.
func cellLinkStatus(c cluster.Client) *models.ClusterLinkStatus {
	l, ok := c.(cluster.CellLinkReporter)
	if !ok {
		return nil
	}
	st, ok := l.CellLink()
	if !ok {
		return nil
	}
	out := &models.ClusterLinkStatus{State: "down", LinkedCellNodes: st.LinkedCellNodes, LeaderKnown: st.LeaderID != ""}
	if st.Up {
		out.State = "up"
	}
	if !st.LastContact.IsZero() {
		age := int64(time.Since(st.LastContact) / time.Second)
		out.SecondsSinceContact = &age
	}
	return out
}
