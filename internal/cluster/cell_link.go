package cluster

import (
	"context"
	"errors"
	"expvar"
	"strconv"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
)

// ErrOrchestratorUnreachable means a remote-mode node
// (SB_CLUSTER_ORCHESTRATOR=remote) reached no node of its control cell: the
// gateway holds no link session, or every try failed before a byte left
// this data plane. Nothing ran in the cell, so the call is safe to send
// again. The API answers 503 orchestrator_unreachable with Retry-After
// (plans/managed-sandbox-plane.md §5.5, Phase 3 item 4). A call that
// reached the cell and may have run keeps its own error (502 or 504), so
// the answer stays true: this one says nothing ran. That is not what keeps
// a retried create from running twice; the SDKs retry 502 and 504 as
// well, and the create's Idempotency-Key (every SDK sends one) is what
// makes the retry safe. The split helps a plain HTTP client that retries
// only a 503.
var ErrOrchestratorUnreachable = errors.New("cluster: the control cell cannot be reached over the link")

// OrchestratorUnreachableRetryAfterSeconds is the Retry-After for
// ErrOrchestratorUnreachable. A link cut lasts seconds to hours; 5 s keeps
// a client's retries cheap for the gateway without making a short cut
// look long.
const OrchestratorUnreachableRetryAfterSeconds = 5

// CellLink is a remote-mode node's view of its link to the control cell,
// for /health (cluster_link) and the aerolvm_cluster_cell_link_up gauge.
type CellLink struct {
	// Up: a gateway holds a session to at least one cell node and knows
	// its leader; a worker had a successful call to the cell within
	// SB_READY_LEADER_GRACE (its ownership lease renews every 5 s).
	Up bool
	// LinkedCellNodes is how many cell nodes a gateway holds a session
	// to. Always 0 on a worker, which reaches the cell through gateways.
	LinkedCellNodes int
	// LeaderID is the cell leader in this node's view, or "".
	LeaderID string
	// LastContact is this node's last successful call to the cell. Zero:
	// none since it started.
	LastContact time.Time
}

// CellLinkReporter is the Cluster side of CellLink: ok is false on a node
// that is not in remote mode.
type CellLinkReporter interface {
	CellLink() (link CellLink, ok bool)
}

// CellLink reports this node's link to its control cell. It reads state
// the link keeps anyway, so it sends nothing: /health may call it as often
// as a load balancer likes.
func (a *Agent) CellLink() (CellLink, bool) {
	if a == nil || a.link == nil {
		return CellLink{}, false
	}
	return a.cellLinkOf(a.link), true
}

func (a *Agent) cellLinkOf(l *agentLink) CellLink {
	a.contact.mu.Lock()
	last := a.contact.last
	a.contact.mu.Unlock()
	info := l.view()
	st := CellLink{LeaderID: info.LeaderID, LastContact: last}
	if l.client != nil {
		st.LinkedCellNodes = len(l.client.Linked())
		st.Up = st.LinkedCellNodes > 0 && info.LeaderID != ""
		return st
	}
	grace := a.cfg.ReadyLeaderGrace
	if grace <= 0 {
		grace = config.DefaultReadyLeaderGrace
	}
	st.Up = !last.IsZero() && time.Since(last) <= grace
	return st
}

// PlacementFeedReporter is the Cluster side of PlacementFeedState.
type PlacementFeedReporter interface {
	PlacementFeedState() (running, loaded bool)
}

// PlacementFeedState says whether this node runs the placement feed and
// whether the feed has loaded the placements at least once. A remote
// gateway is ready only after its feed loaded (service.Ready): before that
// it has nothing to route from in a cut.
func (a *Agent) PlacementFeedState() (running, loaded bool) {
	if a == nil || a.feed == nil {
		return false, false
	}
	a.feed.mu.RLock()
	defer a.feed.mu.RUnlock()
	return true, a.feed.loadedOnce
}

// cellLinkUp is aerolvm_cluster_cell_link_up{key=<SB_CELL_ID>}: 1 while
// this remote-mode node's link to its cell is up, 0 while it is down.
// Absent on flat clusters and on cell nodes. The chart's
// AerolVMCellUnreachable alert fires when no gateway of a data plane has
// the link for 5 minutes.
var cellLinkUp = expvar.NewMap("aerolvm_cluster_cell_link_up")

// cellLinkEvery is how often the gauge is refreshed.
var cellLinkEvery = 5 * time.Second

// watchCellLink keeps the gauge current until ctx ends.
func (a *Agent) watchCellLink(ctx context.Context, l *agentLink) {
	key := strconv.Itoa(a.cfg.CellID)
	if a.cfg.CellID <= 0 {
		key = "1"
	}
	gauge := new(expvar.Int)
	cellLinkUp.Set(key, gauge)
	t := time.NewTicker(cellLinkEvery)
	defer t.Stop()
	for {
		if a.cellLinkOf(l).Up {
			gauge.Set(1)
		} else {
			gauge.Set(0)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
