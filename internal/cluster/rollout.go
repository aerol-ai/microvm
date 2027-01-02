package cluster

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/internal/nodeupgrade"
	"github.com/aerol-ai/microvm/internal/version"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
	"github.com/hashicorp/raft"
)

// The public rollout commands (plans/kubectl-style-cluster-ops.md §6.1,
// §6.6; CEO D6, D10, D11; eng D6, D8). They run on the leader: the API
// forwards every write there. Each one asks decideRollout first, so a
// refusal or a repeat costs no Raft write, and the FSM asks it again when
// the entry applies.

// RolloutError is a refused rollout command: the HTTP status and the body.
type RolloutError struct {
	Status int
	Body   upgradewire.ErrorResponse
}

func (e *RolloutError) Error() string {
	if e.Body.Reason != "" {
		return e.Body.Error + ": " + e.Body.Reason
	}
	return e.Body.Error
}

func rolloutErr(status int, code, reason, hint string, nodes ...string) error {
	return &RolloutError{Status: status, Body: upgradewire.ErrorResponse{Error: code, Reason: reason, Hint: hint, Nodes: nodes}}
}

func verdictErr(v rolloutVerdict) error {
	return rolloutErr(http.StatusConflict, v.Code, v.Reason, v.Hint, v.Nodes...)
}

// Rollouts is the rollout capability of a server (pkg/api/v1). Workers and
// ingress nodes forward to the leader before they get here.
type Rollouts interface {
	GetRollout(ctx context.Context) (*upgradewire.Rollout, error)
	ApplyRollout(ctx context.Context, caller string, req upgradewire.ApplyRequest) (*upgradewire.Rollout, bool, error)
	RolloutCommand(ctx context.Context, caller, command string) (*upgradewire.Rollout, error)
	TransferLeadership(ctx context.Context, to string) (upgradewire.LeaderTransferResponse, error)
	ReportOperatorVersion(ctx context.Context, caller, version string) (upgradewire.OperatorVersionReport, error)
}

// Rollout commands RolloutCommand takes.
const (
	RolloutStop     = evStop
	RolloutResume   = evResume
	RolloutFinalize = evFinalize
	RolloutRollback = evRollback
)

// IsLeader reports whether this server leads Raft.
func (c *Cluster) IsLeader() bool {
	return c != nil && c.raft != nil && c.raft.raft != nil && c.raft.raft.State() == raft.Leader
}

// GetRollout reads the rollout from this server's FSM. A server that is
// still catching up after a restart answers ErrNotCaughtUp.
func (c *Cluster) GetRollout(_ context.Context) (*upgradewire.Rollout, error) {
	if !c.PlacementViewCaughtUp() {
		return nil, ErrNotCaughtUp
	}
	r, active := c.fsm.rolloutView()
	if r == nil {
		return nil, rolloutErr(http.StatusNotFound, "not_found", "this cluster never had a rollout", "")
	}
	out := RolloutAPIView(r, active)
	if rec := c.fsm.operatorVersionView(); rec != nil {
		// The customer's operator reads it here and reports its own
		// version only when this differs (operator_skew.go).
		out.OperatorVersion = rec.Version
	}
	return out, nil
}

// ApplyRollout starts a rollout, or answers the current one (§6.6 table).
// created is true for a new rollout (201).
func (c *Cluster) ApplyRollout(ctx context.Context, caller string, req upgradewire.ApplyRequest) (*upgradewire.Rollout, bool, error) {
	if !c.IsLeader() {
		return nil, false, ErrNotLeader
	}
	// Every check below reads this server's copy: the rollout, the active
	// version, the operator's release and the tokens (checkOperatorSkew).
	// A new leader's copy can trail what the last leader committed
	// (LeaderReadReady). With an older operator record, or none, it would
	// refuse a rollout the cell allows, and after a chart downgrade allow
	// one the cell refuses (#2074). The first apply of a term waits for
	// the term's barrier; later ones read an atomic.
	if err := c.LeaderReadReady(ctx); err != nil {
		return nil, false, err
	}
	if err := c.refuseUnlessOperator(ctx); err != nil {
		return nil, false, err
	}
	if err := c.raftServersRunAtLeast(rolloutFSMOpsVersion, "rollouts"); err != nil {
		return nil, false, rolloutErr(http.StatusConflict, upgradewire.ErrCodeClusterVersion, err.Error(), "upgrade every server to a release with rollouts first (install.sh, once per node)")
	}
	spec, err := c.validateApply(req)
	if err != nil {
		return nil, false, err
	}
	if active := c.fsm.activeFVValue(); spec.Scope != upgradewire.ScopeAll && active < rolloutScopeFSMOpsVersion {
		// One full wave first. The FSM reads a scope only from this
		// active version (rolloutScopeLocked), so below it the entry
		// would move every node: say so instead. Every server running a
		// build with scopes is not enough, unlike raftServersSupport
		// before the first write.
		return nil, false, rolloutErr(http.StatusConflict, upgradewire.ErrCodeClusterVersion,
			fmt.Sprintf("%v: the active cluster version is %d, and rollouts of one half of the cluster need %d", ErrClusterVersion, active, rolloutScopeFSMOpsVersion),
			"run one rollout of every node (no scope) to a release with scopes and let it finalize; scoped rollouts work from then on")
	}
	cur, active := c.fsm.rolloutView()
	v := decideRollout(cur, rolloutEvent{Kind: evApply, Target: spec.TargetVersion, Scope: spec.Scope})
	if err := refuseEndedRollout(cur, v, spec.TargetVersion, req); err != nil {
		return nil, false, err
	}
	forward := false
	switch v.Outcome {
	case outcomeRefused:
		return nil, false, verdictErr(v)
	case outcomeExisting, outcomeNoop:
		if !sameRolloutFiles(cur.Files, spec.Files) {
			return nil, false, rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutConflict,
				fmt.Sprintf("a rollout to %s with other file hashes is %s", cur.TargetVersion, cur.State), "check the release's checksums; roll back or finalize the current rollout first")
		}
		return RolloutAPIView(cur, active), false, nil
	case outcomeRestage:
		if !sameRolloutFiles(cur.Files, spec.Files) {
			return nil, false, rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutConflict,
				fmt.Sprintf("the %s rollout to %s used other file hashes", cur.State, cur.TargetVersion), "roll it back first, then apply the new files")
		}
		// An apply goes to its target. Forward tells the FSM so, and the
		// FSM turns the rollout forward only if it is a rollback when the
		// entry applies (a failed or stopped one), so a rollback that lands
		// after this read goes forward too. Without the field such an entry
		// restages the rollback, which stages nothing: a cluster below the
		// version is told what still works instead.
		err := c.raftServersSupport(rolloutForwardFSMOpsVersion, "rollouts that go forward after a rollback")
		if err != nil && cur.Direction == upgradewire.DirectionRollback {
			return nil, false, rolloutErr(http.StatusConflict, upgradewire.ErrCodeClusterVersion, err.Error(),
				"finish the rollback (aerolvm upgrade rollback); then apply this version again, which starts a new rollout")
		}
		forward = err == nil
	}
	if req.Source == upgradewire.SourceUpload {
		if missing := c.missingUploads(spec.Files); len(missing) > 0 {
			return nil, false, rolloutErr(http.StatusConflict, upgradewire.ErrCodeFilesMissing,
				"the leader does not hold every uploaded file", "upload them with PUT "+upgradewire.ClusterUpgradeFilesPath+"/{sha256} (aerolvm upgrade apply --from does), then apply again", missing...)
		}
	}
	if v.Outcome == outcomeNew {
		rec, err := c.buildRollout(caller, spec, req, cur)
		if err != nil {
			return nil, false, err
		}
		if err := c.checkSkew(rec); err != nil {
			return nil, false, err
		}
		if err := c.checkOperatorSkew(rec); err != nil {
			return nil, false, err
		}
		spec = rec
	}
	res, err := c.proposeRolloutCommand(ctx, RolloutCommand{Event: evApply, New: spec, Target: spec.TargetVersion, Forward: forward})
	if err != nil {
		return nil, false, err
	}
	if res.Verdict.Outcome == outcomeRefused {
		return nil, false, verdictErr(res.Verdict)
	}
	if c.logger != nil {
		c.logger.Info("cluster: rollout applied", "rollout_id", res.Rollout.ID, "target", res.Rollout.TargetVersion,
			"outcome", res.Verdict.Outcome, "caller", caller, "nodes", len(res.Rollout.Nodes))
	}
	c.wakeRollout()
	return RolloutAPIView(res.Rollout, active), res.Verdict.Outcome == outcomeNew, nil
}

// RolloutCommand runs stop, resume, finalize or rollback.
func (c *Cluster) RolloutCommand(ctx context.Context, caller, command string) (*upgradewire.Rollout, error) {
	if !c.IsLeader() {
		return nil, ErrNotLeader
	}
	switch command {
	case evStop, evResume, evFinalize, evRollback:
	default:
		return nil, rolloutErr(http.StatusBadRequest, "bad_request", "unknown rollout command "+command, "")
	}
	if command == evRollback {
		if err := c.refuseUnlessOperator(ctx); err != nil {
			return nil, err
		}
	}
	cur, active := c.fsm.rolloutView()
	v := decideRollout(cur, rolloutEvent{Kind: command})
	switch v.Outcome {
	case outcomeRefused:
		if cur == nil {
			return nil, rolloutErr(http.StatusNotFound, "not_found", "there is no rollout", "")
		}
		return nil, verdictErr(v)
	case outcomeNoop:
		return RolloutAPIView(cur, active), nil
	}
	cmd := RolloutCommand{Event: command, RolloutID: cur.ID}
	switch command {
	case evStop:
		cmd.Error = "stopped by " + caller
	case evFinalize:
		a, err := finalizeActive(cur, c.finalizeTarget)
		if err != nil {
			return nil, err
		}
		cmd.Active = a
	}
	res, err := c.proposeRolloutCommand(ctx, cmd)
	if err != nil {
		return nil, err
	}
	if res.Verdict.Outcome == outcomeRefused {
		return nil, verdictErr(res.Verdict)
	}
	if c.logger != nil {
		c.logger.Info("cluster: rollout command", "rollout_id", cur.ID, "command", command, "caller", caller, "state", res.Rollout.State)
	}
	c.wakeRollout()
	_, active = c.fsm.rolloutView()
	return RolloutAPIView(res.Rollout, active), nil
}

// finalizeTarget is the active version finalize commits: the lowest fv the
// rollout's nodes report (they all run the target now), never below the
// current one, and the target's release.
func (c *Cluster) finalizeTarget(r *RolloutRecord) (ActiveVersion, error) {
	cur := c.fsm.activeFVValue()
	low := 0
	for _, n := range r.sortedNodes() {
		fv := 0
		if n.NodeID == c.nodeID {
			fv = fsmOpsVersion
		} else if m, ok := c.LookupMember(n.NodeID); ok && m.Alive {
			fv = m.FSMOpsVersion
		}
		if fv == 0 {
			return ActiveVersion{}, rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutConflict,
				fmt.Sprintf("node %s does not report its FSM op version (is it up?)", n.NodeID), "wait for it to come back, or delete it", n.NodeID)
		}
		if low == 0 || fv < low {
			low = fv
		}
	}
	if r.Scope == upgradewire.ScopeDataPlane && c.raft != nil && c.raft.raft != nil {
		// The servers are not in a data-plane rollout, and the version
		// must never pass one: the leader takes a server below it out of
		// Raft (removeObsoleteServers). ApplyRollout keeps the data plane
		// at or below the servers' release, so this holds the version
		// only if a server was put back on an older build by hand.
		floor, err := c.raftServerFloor()
		if err != nil {
			return ActiveVersion{}, rolloutErr(http.StatusServiceUnavailable, "retry", err.Error(), "")
		}
		if held := append(floor.unseen, floor.noVersion...); len(held) > 0 {
			return ActiveVersion{}, rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutConflict,
				fmt.Sprintf("servers %v do not report their FSM op version (are they up?)", held), "wait for them to come back, or delete them", held...)
		}
		if floor.fv < low {
			low = floor.fv
		}
	}
	if low < cur {
		low = cur
	}
	return ActiveVersion{FV: low, Release: r.TargetVersion}, nil
}

// finalizeActive is the active version a finalize of r commits: none for
// a servers-only rollout, which is the version floor
// (rolloutScopeFSMOpsVersion). The data plane still runs the older build,
// and a member below the active version gets no placements, so the
// version waits for the data plane's own rollout. The FSM keeps the same
// rule, so an entry from a leader that got this wrong changes nothing.
func finalizeActive(r *RolloutRecord, target func(*RolloutRecord) (ActiveVersion, error)) (*ActiveVersion, error) {
	if r.Scope == upgradewire.ScopeServers {
		return nil, nil
	}
	a, err := target(r)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// proposeRolloutCommand writes one opRolloutCommand on this leader. A
// command an admin call made keeps that call in the rollout record
// (rolloutCallFrom), for its nodes' end events.
func (c *Cluster) proposeRolloutCommand(ctx context.Context, rc RolloutCommand) (rolloutApplyResult, error) {
	if rc.Call == nil {
		rc.Call = c.rolloutCallFrom(ctx)
	}
	payload, err := encodeCommand(command{Op: opRolloutCommand, StampUnixNano: time.Now().UnixNano(), RolloutCmd: &rc})
	if err != nil {
		return rolloutApplyResult{}, err
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return rolloutApplyResult{}, err
	}
	res, _ := result.(rolloutApplyResult)
	return res, nil
}

// proposeRolloutNode writes one opRolloutNode on this leader. A move that
// ends the node carries its end event's stamp (rolloutNodeStamp); a stamp
// the leader cannot admit is dropped, never the move.
func (c *Cluster) proposeRolloutNode(ctx context.Context, u RolloutNodeUpdate) (rolloutApplyResult, error) {
	cmd := command{Op: opRolloutNode, StampUnixNano: time.Now().UnixNano(), RolloutNode: &u}
	payload, err := encodeCommand(cmd)
	if err != nil {
		return rolloutApplyResult{}, err
	}
	if stamp := c.rolloutNodeStamp(u); stamp != nil {
		cmd.ActionLogStamp = stamp
		if out, _, err := c.admitActionLog(payload, cmd, true); err == nil {
			payload = out
		}
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return rolloutApplyResult{}, err
	}
	res, _ := result.(rolloutApplyResult)
	return res, nil
}

// raftTransferTimeout is the error text hashicorp/raft (v1.7.3) answers a
// leadership transfer with when the target has not taken over within one
// election timeout. raft does not export it, so it is matched by text.
const raftTransferTimeout = "leadership transfer timeout"

// leaderTransferGrace is how long past the commit timeout a transfer waits
// for the new leader to show.
const leaderTransferGrace = 5 * time.Second

// transferRaft is the part of raft a leadership transfer uses. *raft.Raft
// is one; transfer tests stand in a fake (transferRaftHook).
type transferRaft interface {
	State() raft.RaftState
	LeadershipTransfer() raft.Future
	LeadershipTransferToServer(id raft.ServerID, address raft.ServerAddress) raft.Future
	LeaderWithID() (raft.ServerAddress, raft.ServerID)
	CurrentTerm() uint64
}

// transferRaft is this server's raft for a leadership transfer, or nil
// when it runs none.
func (c *Cluster) transferRaft() transferRaft {
	switch {
	case c == nil:
		return nil
	case c.transferRaftHook != nil:
		return c.transferRaftHook
	case c.raft == nil || c.raft.raft == nil:
		return nil
	}
	return c.raft.raft
}

// TransferLeadership hands Raft leadership to another voter (to, or the
// most up-to-date one when empty) and waits for the new leader.
func (c *Cluster) TransferLeadership(ctx context.Context, to string) (upgradewire.LeaderTransferResponse, error) {
	r := c.transferRaft()
	if r == nil || r.State() != raft.Leader {
		return upgradewire.LeaderTransferResponse{}, ErrNotLeader
	}
	to = strings.TrimSpace(to)
	var f raft.Future
	if to == "" {
		f = r.LeadershipTransfer()
	} else {
		if to == c.nodeID {
			return upgradewire.LeaderTransferResponse{Leader: c.nodeID, Term: r.CurrentTerm()}, nil
		}
		srv, ok := c.configuredServer(to)
		if !ok || srv.Suffrage != raft.Voter {
			return upgradewire.LeaderTransferResponse{}, rolloutErr(http.StatusBadRequest, "bad_request", to+" is not a Raft voter", "")
		}
		f = r.LeadershipTransferToServer(srv.ID, srv.Address)
	}
	// raft gives up on a transfer after one election timeout, but the
	// target can still win a moment later: its election syncs several
	// BoltDB writes, which are slow on a busy disk (#2542). Answering
	// transfer_failed then told a rollout, the operator or `sandboxd
	// upgrade` that leadership stayed while it moved. So that error waits
	// for a new leader like a transfer that worked, and fails only if this
	// server still leads at the deadline.
	//
	// "In progress" waits the same way: another caller's transfer is still
	// running (a rollout hand-off and a shutdown hand-off at once, or a
	// retry). raft answers it until that transfer's TimeoutNow RPC returns,
	// even after it timed the transfer out (raft.go leaderLoop), and the
	// target can still take over once it reads the RPC. Every other error
	// answers at once, as before.
	futureErr := f.Error()
	if futureErr != nil && futureErr.Error() != raftTransferTimeout && !errors.Is(futureErr, raft.ErrLeadershipTransferInProgress) {
		return upgradewire.LeaderTransferResponse{}, rolloutErr(http.StatusConflict, "transfer_failed", futureErr.Error(), "")
	}
	grace := leaderTransferGrace
	if c.transferGraceHook > 0 {
		grace = c.transferGraceHook
	}
	deadline := time.Now().Add(c.commitTimeout + grace)
	for {
		_, id := r.LeaderWithID()
		if leader := string(id); leader != "" && leader != c.nodeID {
			if c.logger != nil {
				answer := "ok"
				if futureErr != nil {
					answer = futureErr.Error()
				}
				c.logger.Info("cluster: leadership transferred", "from", c.nodeID, "to", leader, "raft_answer", answer)
			}
			return upgradewire.LeaderTransferResponse{Leader: leader, Term: r.CurrentTerm()}, nil
		}
		if time.Now().After(deadline) {
			// This server leads at the deadline: 409, whatever raft answered.
			// Raft's nil too: it answers nil once this server leaves its
			// leader loop on the target's vote request, before the target
			// has won, and if the target's election fails this server can
			// win the next one. 503 is only for no leader at all.
			if r.State() == raft.Leader {
				reason := "leadership came back to this server"
				if futureErr != nil {
					reason = futureErr.Error()
				}
				return upgradewire.LeaderTransferResponse{}, rolloutErr(http.StatusConflict, "transfer_failed", reason, "")
			}
			return upgradewire.LeaderTransferResponse{}, rolloutErr(http.StatusServiceUnavailable, "transfer_failed", "no new leader was elected in time", "")
		}
		select {
		case <-ctx.Done():
			return upgradewire.LeaderTransferResponse{}, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

var (
	rolloutVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	rolloutAssetRe   = regexp.MustCompile(`^(?:v[0-9][A-Za-z0-9.+-]*_)?(sandboxd|toolboxd|caddy)(?:_(linux)_([a-z0-9]+))?$`)
)

// validateApply checks an apply request's inputs and returns the rollout
// header it describes.
func (c *Cluster) validateApply(req upgradewire.ApplyRequest) (*RolloutRecord, error) {
	bad := func(reason string) error { return rolloutErr(http.StatusBadRequest, "bad_request", reason, "") }
	target := strings.TrimSpace(req.Version)
	if !rolloutVersionRe.MatchString(target) {
		return nil, bad(fmt.Sprintf("version %q is not a release tag", req.Version))
	}
	if !req.AllowUnversioned {
		if _, err := release.ParseVersion(target); err != nil {
			return nil, rolloutErr(http.StatusBadRequest, upgradewire.ErrCodeSkew,
				fmt.Sprintf("%s is not a release tag, so it cannot be ordered against the running versions", target), "pass allow_unversioned for a dev or test build")
		}
	}
	switch req.Source {
	case upgradewire.SourceRelease, upgradewire.SourceUpload:
		if len(req.Files) == 0 {
			return nil, bad("files is empty: give every release file's SHA-256")
		}
	case upgradewire.SourceImages:
		// Every node of a Kubernetes-managed cluster is operator-driven:
		// nothing fetches a file, the images are signed and checked by
		// their own digests (C13).
		if !c.cfg.UpgradesByOperator() {
			return nil, bad(fmt.Sprintf("source %q is for a cluster the Kubernetes operator upgrades (SB_UPGRADE_DRIVER=operator)", upgradewire.SourceImages))
		}
		if len(req.Files) > 0 || len(req.FirecrackerFiles) > 0 || len(req.SignedChecksums) > 0 {
			return nil, bad(fmt.Sprintf("source %q takes no files", upgradewire.SourceImages))
		}
	default:
		return nil, bad(fmt.Sprintf("source must be %q or %q", upgradewire.SourceRelease, upgradewire.SourceUpload))
	}
	for name, sum := range req.Files {
		if !upgradewire.SHA256Re.MatchString(sum) {
			return nil, bad(fmt.Sprintf("files[%s]: %q is not 64 lower-case hex digits", name, sum))
		}
		if name != release.FileName && !rolloutAssetRe.MatchString(name) {
			return nil, bad(fmt.Sprintf("files: %q is not a release file (sandboxd, toolboxd, caddy or release.json, optionally _linux_<arch>)", name))
		}
	}
	if err := upgradewire.CheckFirecrackerFiles(req.FirecrackerFiles); err != nil {
		return nil, bad(err.Error())
	}
	if err := upgradewire.CheckSignedChecksums(req.SignedChecksums); err != nil {
		return nil, bad(err.Error())
	}
	if err := upgradewire.CheckScope(req.Scope); err != nil {
		return nil, bad(err.Error())
	}
	if err := checkApplyFloor(req, target); err != nil {
		return nil, err
	}
	// The record keeps every file in one map, the Firecracker ones too, so
	// the FSM is what it was: a server on an older release applies the
	// entry and keeps the names, and as leader its rolloutAssetRe passes
	// them over (nodeFiles), so it sends them to no node.
	files := cloneStringMap(req.Files)
	for name, sum := range req.FirecrackerFiles {
		files[name] = sum
	}
	// The signed checksums join them for the same reason: an older server
	// keeps the names, and its nodeFiles sends them to no node. A newer
	// leader sends them in their own step field (signedChecksumsOf).
	for name, sum := range req.SignedChecksums {
		files[name] = sum
	}
	if _, err := ParseRolloutBatch(req.Batch, 1); err != nil {
		return nil, bad(err.Error())
	}
	if req.PauseAfter < 0 {
		return nil, bad("pause_after must not be negative")
	}
	timeout := upgradewire.DefaultNodeTimeout
	if strings.TrimSpace(req.NodeTimeout) != "" {
		d, err := time.ParseDuration(req.NodeTimeout)
		if err != nil || d <= 0 {
			return nil, bad(fmt.Sprintf("node_timeout %q is not a positive duration", req.NodeTimeout))
		}
		timeout = d
	}
	batch := strings.TrimSpace(req.Batch)
	if batch == "" {
		batch = "10%"
	}
	return &RolloutRecord{
		TargetVersion: target, Source: req.Source, Hold: req.Hold, Batch: batch, PauseAfter: req.PauseAfter,
		NodeTimeoutNanos: int64(timeout), AllowDowntime: req.AllowDowntime, AllowUnversioned: req.AllowUnversioned,
		Files: files, Scope: req.Scope,
	}, nil
}

// checkApplyFloor checks upgrade_from_min (checkScopeVersions applies it).
// A servers-only rollout of a release must carry it, fail closed: the
// leader has no other floor for an images rollout, so a caller that never
// learned it (a fleet manager from before the field) could leave the data
// plane on a release the new servers no longer run beside. A dev build
// (allow_unversioned) cannot be ordered, so it needs none. Like
// release.json's, the floor is a release tag no newer than the target. No
// other scope takes it: nothing would check it there.
func checkApplyFloor(req upgradewire.ApplyRequest, target string) error {
	bad := func(reason, hint string) error { return rolloutErr(http.StatusBadRequest, "bad_request", reason, hint) }
	if req.Scope != upgradewire.ScopeServers {
		if req.UpgradeFromMin != "" {
			return bad(fmt.Sprintf("upgrade_from_min goes with scope %q only", upgradewire.ScopeServers), "leave it out")
		}
		return nil
	}
	if req.UpgradeFromMin == "" {
		if req.AllowUnversioned {
			return nil
		}
		return bad("a servers-only rollout needs upgrade_from_min, the oldest release the target runs beside: without it the leader cannot tell whether the data plane may stay on its release",
			"send the target's upgrade_from_min from its release.json (on Kubernetes, the AerolCluster's spec.orchestrator.controlOnly.upgradeFromMin)")
	}
	from, err := release.ParseVersion(req.UpgradeFromMin)
	if err != nil {
		return bad(fmt.Sprintf("upgrade_from_min %q is not a release tag", req.UpgradeFromMin), "")
	}
	if tgt, err := release.ParseVersion(target); err == nil && from.Compare(tgt) > 0 {
		return bad(fmt.Sprintf("upgrade_from_min %s is newer than the target %s", req.UpgradeFromMin, target), "")
	}
	return nil
}

// ParseRolloutBatch turns --batch into a batch size for workers workers:
// "3" is three, "10%" is 10% rounded up; at least 1 (CEO D10). "0", "0%",
// and anything over 100% are refused. Empty is 10%.
func ParseRolloutBatch(batch string, workers int) (int, error) {
	b := strings.TrimSpace(batch)
	if b == "" {
		b = "10%"
	}
	if pct, ok := strings.CutSuffix(b, "%"); ok {
		p, err := strconv.ParseFloat(pct, 64)
		if err != nil || p <= 0 || p > 100 || math.IsNaN(p) {
			return 0, fmt.Errorf("batch %q: a percentage must be above 0%% and at most 100%%", batch)
		}
		n := int(math.Ceil(float64(workers) * p / 100))
		if n < 1 {
			n = 1
		}
		return n, nil
	}
	n, err := strconv.Atoi(b)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("batch %q: give a count of at least 1 or a percentage such as 10%%", batch)
	}
	return n, nil
}

// sameRolloutFiles is whether a repeated apply names the rollout's files.
// The Firecracker files count only when both name some. A rollout that an
// older CLI or leader started has none (every rollout into the first
// release with them starts on an older leader), so the same apply again
// from a newer CLI ("apply", then "apply --wait") is that rollout, not a
// conflict. The same goes for an older CLI repeating a newer one's.
//
// The signed checksums count the same way: only when both name them, so a
// CLI from before them repeating a newer one's apply, or the other way
// round, is the same rollout. A repeat never adds them to the record (a
// restage keeps its files, and the FSM stays as every server's applies
// it). A node sent no signed checksums reads them from its release URL
// instead (nodeupgrade readReleaseFile); a node that cannot reach it says
// to roll the rollout back and apply it again, which starts a new one
// with this apply's files.
func sameRolloutFiles(cur, spec map[string]string) bool {
	curFiles, curSigned := splitSignedChecksums(cur)
	specFiles, specSigned := splitSignedChecksums(spec)
	curRest, curFC := splitFirecracker(curFiles)
	specRest, specFC := splitFirecracker(specFiles)
	return sameFiles(curRest, specRest) && (len(curFC) == 0 || len(specFC) == 0 || sameFiles(curFC, specFC)) &&
		(len(curSigned) == 0 || len(specSigned) == 0 || sameFiles(curSigned, specSigned))
}

// splitSignedChecksums parts files into checksums.txt with its signature
// and the rest. Either is nil when empty.
func splitSignedChecksums(files map[string]string) (rest, signed map[string]string) {
	for name, sum := range files {
		dst := &rest
		if upgradewire.IsSignedChecksumsFile(name) {
			dst = &signed
		}
		if *dst == nil {
			*dst = map[string]string{}
		}
		(*dst)[name] = sum
	}
	return rest, signed
}

// signedChecksumsOf is the signed checksums of a rollout's files: what a
// step sends every node, of any CPU type, in SignedChecksums. nil when the
// rollout has none (a rollback's previous files, or an apply from a CLI
// from before them).
func signedChecksumsOf(files map[string]string) map[string]string {
	_, signed := splitSignedChecksums(files)
	return signed
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// missingUploads lists the files the leader's store lacks.
func (c *Cluster) missingUploads(files map[string]string) []string {
	var missing []string
	for _, name := range sortedKeys(files) {
		if ok, _ := c.HasUpgradeFile(files[name]); !ok {
			missing = append(missing, name+"="+files[name])
		}
	}
	return missing
}

// newRolloutID makes a rollout ID: the UTC time and four random bytes.
func newRolloutID(now time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "r" + now.UTC().Format("20060102t150405") + "-" + hex.EncodeToString(b[:])
}

// rolloutMember is one node a new rollout covers.
type rolloutMember struct {
	Member
	tier string
}

// buildRollout fills a new rollout: every member that is not deleted and
// is in its scope, its tier, CPU type, order and batch (§6.2), and its own
// cordon mark. prev is the rollout it replaces, if any.
func (c *Cluster) buildRollout(caller string, spec *RolloutRecord, req upgradewire.ApplyRequest, prev *RolloutRecord) (*RolloutRecord, error) {
	voters, err := c.raftVoters()
	if err != nil {
		return nil, rolloutErr(http.StatusServiceUnavailable, "retry", err.Error(), "")
	}
	// With one or two voters, restarting any one leaves no majority up, so
	// the driver restarts no server without allow_downtime (quorumRefusal).
	// Say so now, before anything is staged. A data-plane rollout
	// restarts no server.
	if len(voters) < 3 && !req.AllowDowntime && spec.Scope != upgradewire.ScopeDataPlane {
		reason := "this cluster has one Raft voter: no majority stays up and leadership cannot move while it restarts, so the API is down for that restart (sandboxes keep running)"
		if len(voters) == 2 {
			reason = "this cluster has two Raft voters: while either one restarts, one of two is up, which is no majority, so the API is down for each server restart (sandboxes keep running)"
		}
		return nil, rolloutErr(http.StatusConflict, upgradewire.ErrCodeNeedsDowntime, reason,
			"apply again with allow_downtime (aerolvm upgrade apply --allow-downtime)")
	}
	if err := c.applyWaitsForTheDataPlane(spec.Scope, prev); err != nil {
		return nil, err
	}
	denied := c.fsm.deniedNodeSet()
	drained := c.fsm.drainedNodesSnapshot()
	isVoter := map[string]bool{}
	for _, v := range voters {
		isVoter[v] = true
	}
	configured, _ := c.raftServerIDs()
	seen := map[string]bool{}
	var members []rolloutMember
	add := func(m Member) {
		if m.NodeID == "" || seen[m.NodeID] || denied[m.NodeID] {
			return
		}
		seen[m.NodeID] = true
		members = append(members, rolloutMember{Member: m, tier: rolloutTierOf(m, configured[m.NodeID])})
	}
	for _, m := range c.LocalMembers() {
		add(m)
	}
	if c.link != nil {
		// The witness too, as the version step reads it
		// (lowestLiveMemberFV): a gateway's report lands in the witness
		// first and in the member list a moment later (recordLinkReport).
		// An apply in between would pass the wait above and still see no
		// data plane. Gossip's own entry wins (add skips a repeat).
		for _, m := range c.link.witness.members(linkInternalURL) {
			add(m)
		}
	}
	for id := range configured {
		if !seen[id] {
			add(Member{NodeID: id, Role: "server"})
		}
	}
	var meta *release.Metadata
	if spec.Scope == upgradewire.ScopeServers && !spec.AllowUnversioned {
		meta = c.leaderReleaseMeta(spec.Files)
	}
	if err := checkScopeVersions(spec, members, prev, meta, req.UpgradeFromMin); err != nil {
		return nil, err
	}
	if spec.Scope != upgradewire.ScopeAll {
		var in []rolloutMember
		for _, m := range members {
			if scopeHoldsTier(spec.Scope, m.tier) {
				in = append(in, m)
			}
		}
		if len(in) == 0 {
			return nil, rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutConflict,
				fmt.Sprintf("the cluster has no node a %s rollout moves", scopeName(spec.Scope)), "")
		}
		members = in
	}
	spec.ID = newRolloutID(time.Now())
	spec.Caller = caller
	spec.PreviousVersion = previousVersion(members, spec.TargetVersion)
	spec.Nodes = map[string]*RolloutNodeRecord{}
	if err := orderRolloutNodes(spec, members, c.nodeID, len(voters) == 1); err != nil {
		return nil, err
	}
	for _, id := range sortedNodeIDs(spec.Nodes) {
		n := spec.Nodes[id]
		n.WasCordoned = drained[id]
		// An images rollout carries no files: each node's new image is
		// what it installs (C13). Checking files there refused every
		// operator-driven upgrade (found by the rollout drill on kind).
		if spec.Source == upgradewire.SourceImages {
			continue
		}
		if err := checkNodeFiles(spec.Files, n.Arch); err != nil {
			return nil, rolloutErr(http.StatusBadRequest, "bad_request",
				fmt.Sprintf("%v (node %s runs linux/%s)", err, id, n.Arch), "give the files for every CPU type the cluster runs, one of each binary")
		}
	}
	return spec, nil
}

const (
	nodeupgradeRoleSandboxd = "sandboxd"
	nodeupgradeRoleToolboxd = "toolboxd"
)

// rolloutTierOf puts a member in a tier: a Raft server is a server; then
// an ingress-only node; everything else that owns sandboxes is a worker.
func rolloutTierOf(m Member, raftServer bool) string {
	if raftServer {
		return rolloutTierServer
	}
	if !CanOwnSandboxRole(m.Role) && CanServeControlPlaneRole(m.Role) {
		return rolloutTierServer
	}
	if !CanOwnSandboxRole(m.Role) {
		return rolloutTierIngress
	}
	return rolloutTierWorker
}

// previousVersion is the version most nodes not on the target run: the
// version a rollback goes back to.
func previousVersion(members []rolloutMember, target string) string {
	counts := map[string]int{}
	for _, m := range members {
		if v := strings.TrimSpace(m.Version); v != "" && v != target {
			counts[v]++
		}
	}
	best, bestN := "", 0
	for v, n := range counts {
		if n > bestN || (n == bestN && v < best) {
			best, bestN = v, n
		}
	}
	if best == "" && version.Version != target {
		best = version.Version
	}
	return best
}

// orderRolloutNodes numbers the nodes in §6.2 order: servers one at a time
// with this leader last, then ingress nodes one at a time, then workers in
// batches. With one voter (eng D8) the server goes last of all, after the
// workers. --pause-after cuts the first worker batch (§6.7).
func orderRolloutNodes(r *RolloutRecord, members []rolloutMember, leader string, singleVoter bool) error {
	byTier := map[string][]rolloutMember{}
	for _, m := range members {
		byTier[m.tier] = append(byTier[m.tier], m)
	}
	for tier := range byTier {
		list := byTier[tier]
		sort.Slice(list, func(i, j int) bool {
			if (list[i].NodeID == leader) != (list[j].NodeID == leader) {
				return list[j].NodeID == leader
			}
			return list[i].NodeID < list[j].NodeID
		})
	}
	workers := byTier[rolloutTierWorker]
	size, err := ParseRolloutBatch(r.Batch, len(workers))
	if err != nil {
		return rolloutErr(http.StatusBadRequest, "bad_request", err.Error(), "")
	}
	tiers := []string{rolloutTierServer, rolloutTierIngress, rolloutTierWorker}
	if singleVoter {
		tiers = []string{rolloutTierIngress, rolloutTierWorker, rolloutTierServer}
	}
	order := 0
	for _, tier := range tiers {
		batch, inBatch := 1, 0
		first := size
		if r.PauseAfter > 0 && r.PauseAfter < first {
			first = r.PauseAfter
		}
		for _, m := range byTier[tier] {
			order++
			arch := m.Arch
			if arch == "" {
				arch = "amd64"
			}
			n := &RolloutNodeRecord{
				NodeID: m.NodeID, Role: m.Role, Tier: tier, Arch: arch, State: upgradewire.NodePending,
				Version: m.Version, Order: order,
			}
			if tier == rolloutTierWorker {
				limit := size
				if batch == 1 {
					limit = first
				}
				if inBatch >= limit {
					batch++
					inBatch = 0
				}
				n.Batch = batch
				inBatch++
			}
			if m.Version == r.TargetVersion {
				// Already on the target: nothing to do for it (§6.6).
				n.State = upgradewire.NodeDone
			}
			r.Nodes[m.NodeID] = n
		}
	}
	return nil
}

// nodeFiles is the subset of files a node of arch installs: release.json
// and every binary built for arch. An asset without a CPU type fits every
// node.
func nodeFiles(files map[string]string, arch string) map[string]string {
	out := map[string]string{}
	for name, sum := range files {
		if name == release.FileName {
			out[name] = sum
			continue
		}
		m := rolloutAssetRe.FindStringSubmatch(name)
		if m == nil || (m[3] != "" && m[3] != arch) {
			continue
		}
		out[name] = sum
	}
	return out
}

// nodeFirecrackerFiles is the Firecracker files of files built for arch:
// what a step sends a node in FirecrackerFiles. nil when there are none.
func nodeFirecrackerFiles(files map[string]string, arch string) map[string]string {
	var out map[string]string
	for name, sum := range files {
		if a, ok := upgradewire.FirecrackerFileArch(name); ok && a == arch {
			if out == nil {
				out = map[string]string{}
			}
			out[name] = sum
		}
	}
	return out
}

// splitFirecracker parts files into the Firecracker files and the rest: a
// server's FirecrackerCacheFiles and CacheFiles. Either is nil when empty.
func splitFirecracker(files map[string]string) (rest, fc map[string]string) {
	for name, sum := range files {
		dst := &rest
		if _, ok := upgradewire.FirecrackerFileArch(name); ok {
			dst = &fc
		}
		if *dst == nil {
			*dst = map[string]string{}
		}
		(*dst)[name] = sum
	}
	return rest, fc
}

// checkNodeFiles reports why a node of arch could not install files: no
// sandboxd or toolboxd for it, or two files for one binary.
func checkNodeFiles(files map[string]string, arch string) error {
	roles := map[string]string{}
	for name := range nodeFiles(files, arch) {
		m := rolloutAssetRe.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		if prev, dup := roles[m[1]]; dup {
			return fmt.Errorf("files name two %s files for %s: %s and %s", m[1], arch, prev, name)
		}
		roles[m[1]] = name
	}
	for _, need := range []string{nodeupgradeRoleSandboxd, nodeupgradeRoleToolboxd} {
		if roles[need] == "" {
			return fmt.Errorf("files has no %s for linux/%s", need, arch)
		}
	}
	return nil
}

// checkSkew refuses a downgrade (§6.3 step 3) and, when the leader holds
// the target's release.json, a jump from below its upgrade_from_min (§6.5).
func (c *Cluster) checkSkew(r *RolloutRecord) error {
	if r.AllowUnversioned {
		return nil
	}
	tgt, err := release.ParseVersion(r.TargetVersion)
	if err != nil {
		return rolloutErr(http.StatusBadRequest, upgradewire.ErrCodeSkew, err.Error(), "")
	}
	meta := c.leaderReleaseMeta(r.Files)
	for _, n := range r.sortedNodes() {
		cur, err := release.ParseVersion(n.Version)
		if err != nil {
			continue
		}
		if tgt.Compare(cur) < 0 {
			return rolloutErr(http.StatusConflict, upgradewire.ErrCodeSkew,
				fmt.Sprintf("%s is older than %s, which node %s runs: a downgrade is a rollback", r.TargetVersion, n.Version, n.NodeID), "aerolvm upgrade rollback", n.NodeID)
		}
		if meta != nil {
			if err := meta.UpgradeAllowedFrom(n.Version); err != nil {
				return rolloutErr(http.StatusConflict, upgradewire.ErrCodeSkew, err.Error(), "upgrade through the releases in between first", n.NodeID)
			}
		}
	}
	return nil
}

// checkScopeVersions keeps the two halves of a cluster within the skew the
// servers support (rolloutScopeFSMOpsVersion): the data plane runs a
// release the servers' target runs beside, and never runs ahead of the
// servers. members is every node, both halves; prev is the rollout the
// new one replaces. A node whose version is not a release tag is passed
// over, as checkSkew does.
//
// How far the servers may lead is the target's own word, not a count kept
// here: its upgrade_from_min, the oldest release the target runs beside,
// during a rollout or for as long as a pinned data plane stays behind.
// floor is the caller's copy, which every servers-only rollout of a
// release carries (checkApplyFloor), and the only one an images rollout
// has; meta is the target's release.json when the leader holds it (an
// upload). The data plane must be at or above both. The leader cannot
// count the releases in between (it holds no release list), and a pin of
// a managed cell may last 2 releases that change cluster state
// (plans/managed-sandbox-plane.md, Phase 7 item 1):
// so every release keeps upgrade_from_min at or below the release two
// state-changing releases back (cmd/releasemeta/policy.go), and the fleet
// manager, which holds the release list, ends a pin past that. Nothing
// else limits the lead: the data plane is not in Raft, and the active
// version stays at the data plane's (a servers-only finalize leaves it),
// so the servers apply no op the data plane does not know. checkSkew
// sees only the rollout's own nodes, the servers, so the data plane's
// release is checked here.
//
// A rollout of every node is refused while the servers run ahead of the
// data plane after a scoped rollout. Its rollback would take the servers
// back to the release the data plane runs, below the one they finalized,
// and their one-way migrations may have run (§6.8).
func checkScopeVersions(spec *RolloutRecord, members []rolloutMember, prev *RolloutRecord, meta *release.Metadata, floor string) error {
	if spec.AllowUnversioned {
		return nil
	}
	tgt, err := release.ParseVersion(spec.TargetVersion)
	if err != nil {
		return nil
	}
	var server, data *release.Version
	var serverID, dataID string
	for _, m := range members {
		v, err := release.ParseVersion(m.Version)
		if err != nil {
			continue
		}
		if m.tier == rolloutTierServer {
			if server == nil || v.Compare(*server) < 0 {
				server, serverID = &v, m.NodeID
			}
		} else if data == nil || v.Compare(*data) < 0 {
			data, dataID = &v, m.NodeID
		}
	}
	switch spec.Scope {
	case upgradewire.ScopeServers:
		floors := []string{floor}
		if meta != nil {
			floors = append(floors, meta.UpgradeFromMin)
		}
		for _, from := range floors {
			if data == nil || from == "" {
				continue
			}
			m := release.Metadata{Version: spec.TargetVersion, UpgradeFromMin: from}
			if err := m.UpgradeAllowedFrom(data.String()); err != nil {
				return rolloutErr(http.StatusConflict, upgradewire.ErrCodeSkew,
					fmt.Sprintf("%s runs beside releases from %s on, and data-plane node %s runs %s", spec.TargetVersion, from, dataID, data),
					"move the data plane first (a rollout with scope data-plane)", dataID)
			}
		}
	case upgradewire.ScopeDataPlane:
		if server != nil && tgt.Compare(*server) > 0 {
			return rolloutErr(http.StatusConflict, upgradewire.ErrCodeSkew,
				fmt.Sprintf("%s is newer than %s, which server %s runs: the data plane never runs ahead of the servers", spec.TargetVersion, server, serverID),
				"move the servers first (a rollout with scope servers)", serverID)
		}
	default:
		if prev != nil && prev.Scope != upgradewire.ScopeAll && server != nil && data != nil && server.Compare(*data) > 0 {
			return rolloutErr(http.StatusConflict, upgradewire.ErrCodeRolloutConflict,
				fmt.Sprintf("the servers run %s, ahead of %s on data-plane node %s: rolling back a rollout of every node would take the servers below the release they finalized", server, data, dataID),
				fmt.Sprintf("move the data plane to %s first (a rollout with scope data-plane)", server), dataID)
		}
	}
	return nil
}

// applyWaitsForTheDataPlane holds an apply on a cell that takes links
// until this server has heard its first gateway report (#2065), when
// checkScopeVersions needs a data-plane node to judge it. A remote data
// plane is in the member list only once a gateway reports it
// (link_sync.go), and a server that just started has no report yet.
// Before one, checkScopeVersions sees no data-plane node: a servers-only
// apply would skip its upgrade_from_min check, a data-plane apply would
// find no node to move, and a rollout of every node after a scoped one
// would skip the check that the servers are not ahead of the data plane,
// and move the servers only. The version step waits for the same report
// (reconcileActiveVersion). Gateways report every linkSyncEvery, so
// after a restart the wait is a few seconds. A cell whose data plane
// never linked waits for its first link: until then nothing tells this
// server which build the data plane runs.
//
// A rollout of every node with no scoped one before it (prev) is not
// held: scopes need one full wave first (rolloutScopeFSMOpsVersion), and
// that wave must not wait on a cell whose data plane has not linked yet.
// checkScopeVersions reads no data-plane node for it either. A cell with
// no link never waits.
func (c *Cluster) applyWaitsForTheDataPlane(scope string, prev *RolloutRecord) error {
	afterScoped := prev != nil && prev.Scope != upgradewire.ScopeAll
	if (scope == upgradewire.ScopeAll && !afterScoped) || c.link == nil || c.link.witness.everHeard() {
		return nil
	}
	what := fmt.Sprintf("a %s rollout needs them", scopeName(scope))
	if scope == upgradewire.ScopeAll {
		what = fmt.Sprintf("after the %s rollout %s, a rollout of every node needs them to check the servers are not ahead of the data plane", scopeName(prev.Scope), prev.ID)
	}
	return rolloutErr(http.StatusServiceUnavailable, "retry",
		"this server has had no report from the cell's gateways since it started, so it does not know the data plane's nodes and builds yet, and "+what,
		fmt.Sprintf("apply again in a few seconds: the gateways report every %s. If this lasts, no gateway reaches this server; a cell whose data plane never linked waits for its first link", linkSyncEvery))
}

// leaderReleaseMeta reads the target's release.json from the leader's
// store, when an upload put it there.
func (c *Cluster) leaderReleaseMeta(files map[string]string) *release.Metadata {
	sum := files[release.FileName]
	if sum == "" || c.upgrade == nil {
		return nil
	}
	p, err := c.upgrade.paths()
	if err != nil {
		return nil
	}
	path, err := nodeupgrade.FileStore{Dir: nodeupgrade.FileStoreDir(p.StateDir)}.Path(sum)
	if err != nil {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	meta, err := release.Parse(raw)
	if err != nil {
		return nil
	}
	return &meta
}

// raftVoters lists the voters' IDs; raftServerIDs every configured server.
func (c *Cluster) raftVoters() ([]string, error) {
	f := c.raft.raft.GetConfiguration()
	if err := f.Error(); err != nil {
		return nil, err
	}
	var out []string
	for _, s := range f.Configuration().Servers {
		if s.Suffrage == raft.Voter {
			out = append(out, string(s.ID))
		}
	}
	return out, nil
}

func (c *Cluster) raftServerIDs() (map[string]bool, error) {
	f := c.raft.raft.GetConfiguration()
	if err := f.Error(); err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, s := range f.Configuration().Servers {
		out[string(s.ID)] = true
	}
	return out, nil
}

func sortedNodeIDs(m map[string]*RolloutNodeRecord) []string {
	out := make([]string, 0, len(m))
	for id := range m {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
