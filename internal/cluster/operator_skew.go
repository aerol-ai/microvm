package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/aerol-ai/microvm/pkg/controlplane"
	"github.com/aerol-ai/microvm/pkg/release"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The customer's operator and the cell (plans/managed-sandbox-plane.md
// Phase 7 item 1, "The customer's operator, CRDs and chart", ER20).
//
// A rollout moves only sandboxd: the operator sets each node's agent
// version. The customer's operator, its CRDs and the pod templates it
// builds move only when the customer runs `helm upgrade` (or updates the
// EKS stack). After a few releases an old operator builds pods a new
// sandboxd no longer fits. So the operator reports its own release on
// upgradewire.ClusterUpgradeOperatorPath, and the leader refuses a rollout
// that moves the data plane more than operatorSkewMinors minor releases
// past it. The refusal names the command that fixes it.
//
// What the rule touches, and what it does not:
//   - A servers-only rollout is never refused: it moves no pod the
//     customer's operator builds, and Aerol must be able to patch its own
//     servers whatever the customer runs.
//   - A data-plane rollout and a rollout of every node are checked.
//   - On a cell with an enrollment credential (a BYOC cell), an operator
//     that never reported, or reported a build that is not a release tag,
//     is "unknown": refused, because nothing says its pods fit. A cell
//     with no enrollment credential and no report is a cell whose operator
//     moves with the cell (one chart), so nothing is checked there.
//   - A target that is not a release tag (a dev build, allow_unversioned)
//     cannot be ordered, so it is not checked, like the floor
//     (checkApplyFloor).
//   - There is no flag that skips it. The way past is the chart upgrade.
//
// The record is replicated (opSetOperatorVersion) so every leader decides
// the same way after an election, and it rides in the snapshot. The
// leader writes it only when the version changes.

const (
	// opSetOperatorVersion records the release the customer's operator
	// reported.
	opSetOperatorVersion opCode = 62

	// operatorSkewFSMOpsVersion is the build that applies
	// opSetOperatorVersion. From this active version on, the leader
	// refuses a rollout too far past the customer's operator. The
	// operator holds its report below it, so upgradewire's
	// OperatorVersionFSMOpsVersion must stay equal
	// (TestOperatorSkewVersionMatchesTheWire).
	operatorSkewFSMOpsVersion = 33

	// operatorSkewMinors is how many minor releases a rollout's target
	// may run ahead of the customer's operator (the plan's "one minor
	// release behind", an estimate until a release breaks it).
	operatorSkewMinors = 1

	// Refusal reasons, the keys of operatorSkewRefusals.
	operatorSkewBehind  = "skew"
	operatorSkewUnknown = "unknown"
)

// operatorSkewRefusals counts the leader's refusals of a rollout for the
// customer's operator, by reason. The alert SandboxdRolloutOperatorTooOld
// fires on it: a fleet manager's data-plane wave waits on the customer.
var operatorSkewRefusals = expvar.NewMap("aerolvm_rollout_operator_skew_refusals_total")

func init() {
	// Both series exist from the start, at 0. A key first made by a
	// refusal would be born at 1, and increase() sees no rise in a series
	// that starts there, so a leader's first refusal would never alert.
	operatorSkewRefusals.Add(operatorSkewBehind, 0)
	operatorSkewRefusals.Add(operatorSkewUnknown, 0)
}

// OperatorVersionRecord is the release the customer's operator last
// reported. SetUnixNano is the leader's stamp of the entry that set it.
type OperatorVersionRecord struct {
	Version     string `json:"version"`
	SetUnixNano int64  `json:"set_unix_nano,omitempty"`
}

// operatorVersionApplyResult is the leader FSM's answer to
// opSetOperatorVersion: the record after the entry, and whether it moved.
type operatorVersionApplyResult struct {
	Record  OperatorVersionRecord
	Changed bool
}

// applySetOperatorVersionLocked stores the reported version. The same
// version again changes nothing, so a retried proposal is harmless.
func (f *placementFSM) applySetOperatorVersionLocked(cmd command) (any, error) {
	in := cmd.OperatorVersion
	if in == nil || !rolloutVersionRe.MatchString(in.Version) {
		return nil, errors.New("placementFSM: opSetOperatorVersion requires a version")
	}
	if f.operatorVersion != nil && f.operatorVersion.Version == in.Version {
		return operatorVersionApplyResult{Record: *f.operatorVersion}, nil
	}
	rec := OperatorVersionRecord{Version: in.Version, SetUnixNano: cmd.StampUnixNano}
	f.operatorVersion = &rec
	return operatorVersionApplyResult{Record: rec, Changed: true}, nil
}

// operatorVersionView returns a copy of the record, or nil.
func (f *placementFSM) operatorVersionView() *OperatorVersionRecord {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return cloneOperatorVersion(f.operatorVersion)
}

// restoreOperatorVersionLocked takes the record from a snapshot; an older
// snapshot has none.
func (f *placementFSM) restoreOperatorVersionLocked(rec *OperatorVersionRecord) {
	f.operatorVersion = nil
	if rec != nil && rec.Version != "" {
		f.operatorVersion = cloneOperatorVersion(rec)
	}
}

func cloneOperatorVersion(r *OperatorVersionRecord) *OperatorVersionRecord {
	if r == nil {
		return nil
	}
	cp := *r
	return &cp
}

// hasRole reports whether any token in the table has role. It reads every
// row, so only rare paths (a rollout apply) call it.
func (s *apiTokenState) hasRole(role controlplane.Role) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rec := range s.byID {
		if rec.Role == role {
			return true
		}
	}
	return false
}

// ReportOperatorVersion records the release the customer's operator runs.
// It runs on the leader; the API forwards a call that reaches another
// server. A version equal to the record writes nothing.
func (c *Cluster) ReportOperatorVersion(ctx context.Context, caller, version string) (upgradewire.OperatorVersionReport, error) {
	if !c.IsLeader() {
		return upgradewire.OperatorVersionReport{}, ErrNotLeader
	}
	version = strings.TrimSpace(version)
	if !rolloutVersionRe.MatchString(version) {
		return upgradewire.OperatorVersionReport{}, rolloutErr(http.StatusBadRequest, "bad_request",
			fmt.Sprintf("version %q is not a build version", version), "send the operator's own release, for example v0.8.0")
	}
	if cur := c.fsm.operatorVersionView(); cur != nil && cur.Version == version {
		return upgradewire.OperatorVersionReport{Version: version}, nil
	}
	if err := c.raftServersSupport(operatorSkewFSMOpsVersion, "operator version reports"); err != nil {
		// Nothing is refused for the operator below the version either, so
		// the operator can leave it and ask again later.
		return upgradewire.OperatorVersionReport{}, rolloutErr(http.StatusConflict, upgradewire.ErrCodeClusterVersion, err.Error(), "")
	}
	payload, err := encodeCommand(command{Op: opSetOperatorVersion, StampUnixNano: time.Now().UnixNano(), OperatorVersion: &OperatorVersionRecord{Version: version}})
	if err != nil {
		return upgradewire.OperatorVersionReport{}, err
	}
	result, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return upgradewire.OperatorVersionReport{}, err
	}
	res, _ := result.(operatorVersionApplyResult)
	if res.Changed && c.logger != nil {
		c.logger.Info("cluster: the customer's operator reported its version", "version", res.Record.Version, "caller", caller)
	}
	return upgradewire.OperatorVersionReport{Version: res.Record.Version, Changed: res.Changed}, nil
}

// checkOperatorSkew refuses a new rollout that would move the data plane
// past what the customer's operator can build pods for (the rules at the
// top of this file). It counts each refusal by reason.
func (c *Cluster) checkOperatorSkew(r *RolloutRecord) error {
	if r.Scope == upgradewire.ScopeServers || c.fsm.activeFVValue() < operatorSkewFSMOpsVersion {
		return nil
	}
	tgt, err := release.ParseVersion(r.TargetVersion)
	if err != nil {
		return nil
	}
	rec := c.fsm.operatorVersionView()
	if rec == nil && !c.fsm.apiTokens().hasRole(controlplane.RoleEnrollment) {
		return nil
	}
	reason, verdict := operatorSkewVerdict(tgt, rec)
	if reason == "" {
		return nil
	}
	operatorSkewRefusals.Add(reason, 1)
	return rolloutErr(http.StatusConflict, upgradewire.ErrCodeOperatorSkew,
		fmt.Sprintf("the rollout to %s waits for the customer's operator: %s", r.TargetVersion, verdict), operatorUpgradeHint(r.TargetVersion))
}

// operatorSkewVerdict decides for a target and the recorded operator
// version (nil: none). It returns the refusal's reason key and words, or
// "" when the rollout may go on.
func operatorSkewVerdict(tgt release.Version, rec *OperatorVersionRecord) (string, string) {
	if rec == nil {
		return operatorSkewUnknown, "it has not reported its version, so the cell cannot tell whether it builds pods that fit the new sandboxd"
	}
	op, err := release.ParseVersion(rec.Version)
	if err != nil {
		return operatorSkewUnknown, fmt.Sprintf("it runs %s, which is not a release, so the cell cannot order it", rec.Version)
	}
	if tgt.Major > op.Major || (tgt.Major == op.Major && tgt.Minor > op.Minor+operatorSkewMinors) {
		return operatorSkewBehind, fmt.Sprintf("it runs %s, and a rollout may lead it by at most %d minor release", rec.Version, operatorSkewMinors)
	}
	return "", ""
}

// operatorUpgradeHint is the command the customer runs: the chart of the
// target's release brings the operator that fits it. The chart's version
// is the release without its "v" (release.yml). The cell does not know
// the release name or the namespace the customer installed the chart
// with, so the command names them as placeholders and says the usual
// ones (#2074). A fixed name would give a customer who chose others a
// command that fails, or that installs a second copy.
func operatorUpgradeHint(target string) string {
	return fmt.Sprintf("the customer upgrades the AerolVM chart in their cluster, with the release name and namespace they installed it with (aerolvm and aerolvm-system unless they chose others): "+
		"helm upgrade <release> oci://ghcr.io/aerol-ai/charts/aerolvm --version %s --namespace <namespace> --reuse-values "+
		"(on the EKS stack: update the stack with AerolVM version %s). The operator reports its new version by itself; then apply again",
		strings.TrimPrefix(target, "v"), target)
}
