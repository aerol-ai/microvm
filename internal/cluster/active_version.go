package cluster

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/internal/version"
	"github.com/hashicorp/raft"
)

// One active cluster version, in Raft (plans/kubectl-style-cluster-ops.md
// §6.5, CEO D10).
//
// Before this, each cross-node write checked "every Raft server's fv >= the
// feature's version" (raftServersRunAtLeast). Now it checks the active
// version: the newest op set every member has agreed to use. The active
// version moves only forward, and only at three points:
//
//  1. The first write. Once every Raft server runs a build that knows
//     opSetActiveVersion, the leader writes the LOWEST fv among the
//     servers. That is exactly what today's check allows, so nothing that is
//     on today turns off; and old servers never meet an op they don't know,
//     because the write waits for all of them.
//  2. Finalize. A rollout's finalize commits the target's fv (fsm_rollout.go).
//     With --hold, nothing else moves it, so rollback stays safe.
//  3. No rollout. With no rollout in flight (none, or the last one finalized
//     or rolled back), the leader moves it up to the lowest fv every live
//     member reports, servers, workers and ingress nodes alike. This keeps
//     `sandboxd upgrade node` and install.sh upgrades, which make no rollout,
//     turning features on once the whole fleet runs the new build. It never
//     moves past a server in the Raft configuration, a down one included
//     (raftServerFloor): see there for why.
//
// Until the first write the old check stands, so a cluster mid-way through
// its first upgrade into this release behaves as it always did.
//
// A member whose fv is below the active version (it was down while the
// version moved) is obsolete: it gets no placements (placement.go), and a
// server is kept out of Raft until it is upgraded (voter_autojoin.go), so it
// never replays an op it cannot apply.

// activeVersionReconcileEvery is how often the leader checks the first
// write and the no-rollout advance. Moving the version is never urgent.
const activeVersionReconcileEvery = 10 * time.Second

// ActiveFSMOpsVersion returns the active version's fv, 0 when it was never
// written.
func (c *Cluster) ActiveFSMOpsVersion() int {
	if c == nil || c.fsm == nil {
		return 0
	}
	return c.fsm.activeFVValue()
}

// PublicInternalActiveVersionPath serves a server's active version to the
// nodes that hold no FSM: workers and gateways (Agent.ActiveFSMOpsVersion).
const PublicInternalActiveVersionPath = "/v1/cluster/internal/active-version"

// ActiveVersionResponse is the wire shape of PublicInternalActiveVersionPath.
type ActiveVersionResponse struct {
	FSMOpsVersion int `json:"fsm_ops_version"`
}

// activeVersionTTL bounds how often an agent asks. The version moves only at
// an upgrade's end; 10s of lag only delays what it turns on, and caps the
// load at one request per agent per 10s, as for the drained set.
const activeVersionTTL = 10 * time.Second

type activeVersionCache struct {
	mu sync.Mutex
	fv int
	// fetchedAt is when a server was last asked, whether it answered or
	// not: a failed ask waits out the TTL too, so a hung server costs each
	// agent one wait per TTL, not one per caller.
	fetchedAt time.Time
}

// ActiveFSMOpsVersion returns the control plane's active version, cached for
// activeVersionTTL, so a gateway or worker reads the same version a server
// reads from its FSM. 0 until a server has answered: a node that cannot
// read the version must not offer what the version turns on. A failed
// refresh keeps the last answer, which is never too high: the active version
// only moves forward. It is not asked again for activeVersionTTL either way.
func (a *Agent) ActiveFSMOpsVersion() int {
	if a == nil {
		return 0
	}
	a.activeVersion.mu.Lock()
	defer a.activeVersion.mu.Unlock()
	if !a.activeVersion.fetchedAt.IsZero() && time.Since(a.activeVersion.fetchedAt) < activeVersionTTL {
		return a.activeVersion.fv
	}
	a.activeVersion.fetchedAt = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), controlPlaneRequestTimeout)
	defer cancel()
	var resp ActiveVersionResponse
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, PublicInternalActiveVersionPath, PublicInternalActiveVersionPath, nil, &resp); err != nil {
		if a.logger != nil {
			a.logger.Warn("cluster agent: active version lookup failed; using the last known one", "err", err, "fv", a.activeVersion.fv)
		}
		return a.activeVersion.fv
	}
	a.activeVersion.fv = resp.FSMOpsVersion
	return a.activeVersion.fv
}

// raftServersSupport is the cross-node write gate: the active version when
// it exists, else today's per-server check.
func (c *Cluster) raftServersSupport(min int, feature string) error {
	if active := c.fsm.activeFVValue(); active > 0 {
		if active >= min {
			return nil
		}
		return fmt.Errorf("%w: the active cluster version is %d and %s need %d; finalize the rollout that brings it (aerolvm upgrade finalize)", ErrClusterVersion, active, feature, min)
	}
	return c.raftServersRunAtLeast(min, feature)
}

// raftServersRunAtLeast reports whether every Raft server runs a build that
// applies ops of version min. It gates the ops that must never reach a
// replica that would fail them: the rollout ops and the active version's own
// write. Every server in the Raft configuration counts, failed ones
// included: a failed server counts at its last-known gossip meta because it
// replays the log when it returns, and one with no gossip entry at all
// counts as an old build. A half-upgraded cluster answers ErrClusterVersion
// instead of committing an op some replica would skip.
func (c *Cluster) raftServersRunAtLeast(min int, feature string) error {
	future := c.raft.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return fmt.Errorf("cluster: read raft configuration: %w", err)
	}
	for _, srv := range future.Configuration().Servers {
		id := string(srv.ID)
		v := 0
		if id == c.nodeID {
			v = fsmOpsVersion
		} else if c.gossip != nil {
			if m, ok := c.gossip.lookupMember(id); ok {
				v = m.FSMOpsVersion
			}
		}
		if v < min {
			return fmt.Errorf("%w: server %s reports FSM ops version %d, %s need %d", ErrClusterVersion, id, v, feature, min)
		}
	}
	return nil
}

// reconcileActiveVersion is the leader's step for points 1 and 3 above.
//
// Every server in the Raft configuration must apply op 48 (the check below
// on rolloutFSMOpsVersion) and every op the new version turns on. So the
// version never passes the lowest fv among those servers, down ones
// included, and a server gossip knows nothing about holds it where it is.
func (c *Cluster) reconcileActiveVersion(ctx context.Context) {
	if c == nil || c.raft == nil || c.raft.raft == nil || c.raft.raft.State() != raft.Leader {
		return
	}
	floor, err := c.raftServerFloor()
	if err != nil {
		return
	}
	cur := c.fsm.activeFVValue()
	target, release := floor.fv, floor.release
	if cur > 0 {
		r, active := c.fsm.rolloutView()
		if !rolloutTerminal(r) {
			return
		}
		if active.Scoped {
			// The version floor (ActiveVersion.Scoped): the FSM would
			// apply this write as a no-op, so do not propose it. The live
			// floor below is no stand-in for a data plane held on an older
			// build: one that is down, restarting or unheard for one pass
			// is not in it.
			c.activeHold.hold(c.logger, fmt.Sprintf("scoped at %d", cur),
				"cluster: "+activeVersionWaitsLog+" for a rollout's finalize: a rollout moved one half of the cluster, so only the finalize of a data-plane rollout, or of a rollout of every node, moves the version",
				"active_fv", cur, "release", active.Release)
			return
		}
		if c.link != nil && !c.link.witness.everHeard() {
			// A remote data plane is in the member list only once a
			// gateway reports it (link_sync.go). A leader that just
			// started has no report yet, so its live floor holds only the
			// servers, which may run a newer build (a servers-only
			// rollout): moving to it would leave the whole data plane
			// below the active version, with no placements.
			c.activeHold.hold(c.logger, fmt.Sprintf("no gateway report at %d", cur),
				"cluster: "+activeVersionWaitsLog+" for the first gateway report: until one comes, this leader does not know which build the data plane runs",
				"active_fv", cur)
			return
		}
		live, liveRelease := c.lowestLiveMemberFV()
		if live <= cur {
			// Nothing to move to, so no server holds the version back.
			c.activeHold.clear()
			return
		}
		if live < target {
			target, release = live, liveRelease
		}
	}
	if len(floor.unseen) > 0 || len(floor.noVersion) > 0 {
		// One line per kind, as each has its own way out. Past the first
		// write a live server that sends no version never gets here: it
		// holds the live floor at 0 (lowestLiveMemberFV), and the alert on
		// members below the active version counts it.
		if c.activeHold.changed(fmt.Sprintf("unseen %v, no version %v at %d", floor.unseen, floor.noVersion, cur)) {
			if len(floor.unseen) > 0 {
				c.logger.Warn("cluster: "+activeVersionWaitsLog+": gossip has not seen these Raft servers alive with a version, and each may replay the log on an older build",
					"servers", floor.unseen, "active_fv", cur, "way_out", activeVersionWayOut)
			}
			if len(floor.noVersion) > 0 {
				c.logger.Warn("cluster: "+activeVersionWaitsLog+": these Raft servers are up but send no version, so each may run an older build",
					"servers", floor.noVersion, "active_fv", cur, "way_out", activeVersionNoVersionWayOut)
			}
		}
		return
	}
	if target <= cur {
		// Every live member runs a newer build, so the server at the
		// floor is down: a live one would be in the live floor too.
		c.activeHold.hold(c.logger, fmt.Sprintf("down %s at %d from %d", floor.nodeID, floor.fv, cur),
			"cluster: "+activeVersionWaitsLog+" for a Raft server that is down: it replays the log on the build it last reported when it comes back",
			"node_id", floor.nodeID, "fv", floor.fv, "build", floor.release, "active_fv", cur, "way_out", activeVersionWayOut)
		return
	}
	c.activeHold.clear()
	if target < rolloutFSMOpsVersion {
		return
	}
	res, err := c.writeActiveVersion(ctx, ActiveVersionCommand{FV: target, ExpectFV: cur, Release: release})
	if err != nil {
		c.logger.Warn("cluster: could not write the active cluster version; will retry", "fv", target, "err", err)
		return
	}
	if res.Changed {
		c.logger.Info("cluster: active cluster version moved", "from_fv", cur, "to_fv", res.Active.FV, "release", res.Active.Release)
	}
}

// activeVersionWaitsLog starts every line reconcileActiveVersion logs when
// a server holds the version back. activeVersionWayOut is what the lines
// for a server that is down tell the operator. A server that is up but
// sends no version needs its own (activeVersionNoVersionWayOut): the
// leader never takes it out of Raft for that. The dead-owner loop skips a
// live node, and removeObsoleteServers skips one that sends no version.
const (
	activeVersionWaitsLog        = "the active cluster version waits"
	activeVersionWayOut          = "the leader takes a server out of Raft once it has been down for SB_DEAD_OWNER_GRACE (or its restart window); `aerolvm delete node` removes one that is gone for good"
	activeVersionNoVersionWayOut = "the leader does not take it out of Raft for this: upgrade it if it runs an old build; if it runs a new one, its own log says its gossip record is over the size limit, so shorten its node ID and addresses until the record fits"
)

// activeVersionHold is the hold reconcileActiveVersion last logged. The
// leader runs the step every activeVersionReconcileEvery, and a server can
// hold the version back for minutes, so it logs a hold once per change,
// not on every run.
type activeVersionHold struct {
	mu    sync.Mutex
	state string
}

// hold logs msg with args when state differs from the last hold.
func (h *activeVersionHold) hold(logger *slog.Logger, state, msg string, args ...any) {
	if h.changed(state) && logger != nil {
		logger.Warn(msg, args...)
	}
}

// changed makes state the last hold and reports whether it differs from
// the one before: the caller logs only then.
func (h *activeVersionHold) changed(state string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if state == h.state {
		return false
	}
	h.state = state
	return true
}

// clear forgets the last hold, so the next one logs again.
func (h *activeVersionHold) clear() {
	h.mu.Lock()
	h.state = ""
	h.mu.Unlock()
}

// writeActiveVersion proposes opSetActiveVersion on this leader.
func (c *Cluster) writeActiveVersion(ctx context.Context, cmd ActiveVersionCommand) (activeVersionApplyResult, error) {
	payload, err := encodeCommand(command{Op: opSetActiveVersion, StampUnixNano: time.Now().UnixNano(), ActiveVersion: &cmd})
	if err != nil {
		return activeVersionApplyResult{}, err
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return activeVersionApplyResult{}, err
	}
	res, _ := result.(activeVersionApplyResult)
	return res, nil
}

// serverFloor is raftServerFloor's answer.
type serverFloor struct {
	// fv is the lowest fv a server in the Raft configuration reports, and
	// release and nodeID the build and ID of the server that reports it.
	fv      int
	release string
	nodeID  string
	// unseen and noVersion list, sorted, the servers gossip has no fv
	// for. unseen are not alive in gossip: down, or never heard of.
	// noVersion are alive but send none: an old build, or a record cut
	// down below its fv to fit the size limit.
	unseen    []string
	noVersion []string
}

// raftServerFloor reads the lowest fv among the servers in the Raft
// configuration, self included. A server counts at the fv its gossip meta
// last carried, alive or not. A server that is down is still in Raft, and
// when it comes back the leader sends it every entry it missed, often
// before gossip shows it alive again; removeObsoleteServers takes it out
// only after that. So it would apply ops it does not know if the version
// had moved past it. Gossip keeps a dead member's meta only until its next
// refresh (a few seconds); after that the server is unknown, as is one
// whose meta carries no fv. An unknown server may run any build, so the
// caller must not move the version while there is one. A server that is
// down leaves this count only when it leaves the configuration: the
// dead-owner loop removes it after its grace, or an operator deletes the
// node. A live server that sends no fv stays until it sends one, so it is
// listed apart (noVersion).
//
// Every server in the configuration counts, voter or not: a non-voter
// replays the log too. Workers and ingress nodes outside Raft replay
// nothing, so they do not count here.
func (c *Cluster) raftServerFloor() (serverFloor, error) {
	future := c.raft.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return serverFloor{}, fmt.Errorf("cluster: read raft configuration: %w", err)
	}
	out := serverFloor{fv: fsmOpsVersion, release: version.Version, nodeID: c.nodeID}
	for _, srv := range future.Configuration().Servers {
		id := string(srv.ID)
		if id == c.nodeID {
			continue
		}
		m, ok := c.gossip.lookupMember(id)
		switch {
		case ok && m.Alive && m.FSMOpsVersion == 0:
			out.noVersion = append(out.noVersion, id)
			continue
		case !ok || m.FSMOpsVersion == 0:
			out.unseen = append(out.unseen, id)
			continue
		}
		if m.FSMOpsVersion < out.fv {
			out.fv, out.release, out.nodeID = m.FSMOpsVersion, m.Version, id
		}
	}
	sort.Strings(out.unseen)
	sort.Strings(out.noVersion)
	return out, nil
}

// lowestLiveMemberFV is the lowest fv any live member reports (self
// included) and that member's build.
func (c *Cluster) lowestLiveMemberFV() (int, string) {
	low, release := fsmOpsVersion, version.Version
	if c.gossip == nil {
		return low, release
	}
	for _, m := range c.gossip.members() {
		if !m.Alive || m.NodeID == c.nodeID {
			continue
		}
		if m.FSMOpsVersion < low {
			low, release = m.FSMOpsVersion, m.Version
		}
	}
	if c.link != nil {
		// The witness too, not only the member list: a gateway's report
		// lands in the witness first and in the member list a moment
		// later (recordLinkReport), and the step must never see the
		// report without its nodes (everHeard in reconcileActiveVersion).
		for _, m := range c.link.witness.members(linkInternalURL) {
			if m.Alive && m.FSMOpsVersion < low {
				low, release = m.FSMOpsVersion, m.Version
			}
		}
	}
	return low, release
}

// memberObsolete reports whether a member's fv is below the active
// version. A cluster whose active version was never written has none.
func (c *Cluster) memberObsolete(fv int) bool {
	active := c.fsm.activeFVValue()
	return active > 0 && fv < active
}

// peerObsolete reports whether nodeID gossips an fv below the active
// cluster version. An fv of 0 is unknown (meta not yet seen, or cut to its
// last fallback tier), never obsolete: refusing on it would push a healthy
// server out of Raft.
func (c *Cluster) peerObsolete(nodeID string) bool {
	if c.gossip == nil {
		return false
	}
	m, ok := c.gossip.lookupMember(nodeID)
	return ok && m.FSMOpsVersion > 0 && c.memberObsolete(m.FSMOpsVersion)
}

// removeObsoleteServers takes every live Raft server below the active
// version out of the configuration (§6.5, Codex outside review finding 7):
// it would fail the ops it does not know when it replays them. It comes
// back through handleMemberJoin once it runs a build at the active version.
// Dead servers are left to the dead-owner loop; self is never removed.
func (c *Cluster) removeObsoleteServers() {
	if c.fsm.activeFVValue() == 0 || c.gossip == nil {
		return
	}
	cfg := c.raft.raft.GetConfiguration()
	if cfg.Error() != nil {
		return
	}
	for _, srv := range cfg.Configuration().Servers {
		id := string(srv.ID)
		if id == c.nodeID {
			continue
		}
		m, ok := c.gossip.lookupMember(id)
		if !ok || !m.Alive || m.FSMOpsVersion == 0 || !c.memberObsolete(m.FSMOpsVersion) {
			continue
		}
		c.raftMembershipMu.Lock()
		err := c.raft.raft.RemoveServer(srv.ID, 0, c.commitTimeout).Error()
		c.raftMembershipMu.Unlock()
		if err != nil {
			c.logger.Warn("cluster: could not remove a server below the active cluster version; will retry",
				"node_id", id, "fv", m.FSMOpsVersion, "active_fv", c.fsm.activeFVValue(), "err", err)
			continue
		}
		obsoleteServersRemoved.Add(1)
		c.logger.Warn("cluster: removed a server below the active cluster version from Raft until it is upgraded",
			"node_id", id, "fv", m.FSMOpsVersion, "build", m.Version, "active_fv", c.fsm.activeFVValue())
	}
}

// membersBelowActive counts live members below the active version, for
// the alert (§10.1). A member that reports no version (0) counts too: its
// meta is not seen, or it chose not to say, and either needs a look (the
// alert waits 15 minutes, past a join's first gossip).
func (c *Cluster) membersBelowActive() int {
	if c == nil || c.gossip == nil || c.fsm.activeFVValue() == 0 {
		return 0
	}
	n := 0
	for _, m := range c.gossip.members() {
		if m.Alive && m.NodeID != c.nodeID && (m.FSMOpsVersion == 0 || c.memberObsolete(m.FSMOpsVersion)) {
			n++
		}
	}
	return n
}

// ActiveVersion returns the active cluster version and whether it was ever
// written.
func (c *Cluster) ActiveVersion() (ActiveVersion, bool) {
	if c == nil || c.fsm == nil {
		return ActiveVersion{}, false
	}
	return c.fsm.activeVersionView()
}
