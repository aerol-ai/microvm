package controller

import (
	"context"
	"fmt"
	"net/http"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/aerol-ai/microvm/internal/version"
	v1 "github.com/aerol-ai/microvm/operator/api/v1alpha1"
	"github.com/aerol-ai/microvm/operator/internal/aerolapi"
	"github.com/aerol-ai/microvm/pkg/upgradewire"
)

// The customer's operator tells its remote cell which release it runs
// (plans/managed-sandbox-plane.md Phase 7 item 1, ER20). A rollout moves
// only sandboxd; this operator, its CRDs and the pods it builds move only
// with the customer's chart upgrade. The cell refuses a data-plane rollout
// more than one minor release past this release, and on a BYOC cell one
// whose operator never said (internal/cluster operator_skew.go). The
// refusal names the chart upgrade.
//
// Every write to the cell is an admin write in its action log, so this
// operator sends its release only when the cell does not show it: the
// rollout read carries the cell's record (OperatorVersion). With no rollout
// to read, it sends once per process.
//
// The cell keeps the record only from upgradewire.OperatorVersionFSMOpsVersion
// on (#2074 item 1). Below it the cell refuses the send (409
// cluster_version) and logs it, and it refuses no rollout for this
// operator. So while the rollout read shows an active version below it,
// this operator sends nothing. The finalize that brings it moves the
// read's ActiveFSMOpsVersion, and a moved active version means a send on
// the next pass, with no wait. Otherwise a send that failed before the
// finalize would hold the record back for up to operatorReportRetry, and
// the first data-plane rollout after it would be refused as "operator
// unknown".
//
// A send that did not land is tried again after operatorReportWait: short
// at first, then up to operatorReportRetry.

// operatorReportRetry is how long this operator waits before it sends the
// same release to a cell again when the cell took it but a read still
// shows another version: the read may trail the write. It is also the
// longest wait after failed sends.
const operatorReportRetry = 15 * time.Minute

// operatorReportFirstRetry is the wait after one failed send. Each
// further failure in a row doubles it, up to operatorReportRetry. A send
// lost to a leader election or a dropped connection goes again soon; a
// cell that keeps refusing still gets one send per operatorReportRetry.
const operatorReportFirstRetry = 30 * time.Second

// operatorRelease is the release this operator runs, as release.yml
// stamps it into internal/version ("dev" in a build it did not make).
// Tests replace it.
var operatorRelease = version.Version

// operatorReport is the last release this operator sent to one cell.
type operatorReport struct {
	version string
	at      time.Time
	ok      bool
	// fv is the highest active cluster version a rollout read showed at
	// a send (0: none yet). The real version only rises, but reads from
	// servers that trail can show a lower one. Kept as the highest, a
	// lower read neither counts as a move later nor resets fails, so
	// reads that go back and forth cannot defeat the wait.
	fv int
	// fails counts the failed sends in a row of this release at this fv.
	fails int
}

// readFV is the active cluster version a rollout read shows (0: none).
func readFV(ro *upgradewire.Rollout) int {
	if ro == nil {
		return 0
	}
	return ro.ActiveFSMOpsVersion
}

// operatorReportDue reports whether this operator sends own to a cell
// now. ro is the rollout read (nil: the cell never had one); last is the
// cell's last send.
func operatorReportDue(own string, ro *upgradewire.Rollout, last operatorReport, now time.Time) bool {
	fv := readFV(ro)
	switch {
	case ro != nil && ro.OperatorVersion == own:
		return false
	case fv > 0 && fv < upgradewire.OperatorVersionFSMOpsVersion:
		// The cell would refuse the send and log it. A read with no
		// active version (0) still sends: such a cell takes the report
		// once all its servers run a build that has it.
		return false
	case last.version != own:
		return true
	case fv > last.fv:
		// The cell's active version rose past the highest a send saw:
		// the finalize that lets it keep the record.
		return true
	case last.ok:
		return ro != nil && now.Sub(last.at) >= operatorReportRetry
	}
	return now.Sub(last.at) >= operatorReportWait(last.fails)
}

// operatorReportWait is the wait after fails failed sends in a row.
func operatorReportWait(fails int) time.Duration {
	d := operatorReportFirstRetry
	for i := 1; i < fails && d < operatorReportRetry; i++ {
		d *= 2
	}
	return min(d, operatorReportRetry)
}

// reportOperatorVersion sends this operator's release to a remote cell
// when the cell does not show it yet (operatorReportDue). ro is the
// rollout read (nil: the cell never had one). A failure stops nothing
// here: the cell's refusal is what holds a rollout back.
func (r *ClusterReconciler) reportOperatorVersion(ctx context.Context, c *v1.AerolCluster, api AerolAPI, ro *upgradewire.Rollout) {
	own := operatorRelease
	r.opReportMu.Lock()
	last := r.opReported[c.UID]
	r.opReportMu.Unlock()
	if !operatorReportDue(own, ro, last, r.now()) {
		return
	}
	_, err := api.ReportOperatorVersion(ctx, own)
	sent := operatorReport{version: own, at: r.now(), ok: err == nil, fv: max(readFV(ro), last.fv)}
	if err != nil {
		sent.fails = 1
		if !last.ok && last.version == own && last.fv == sent.fv {
			sent.fails = last.fails + 1
		}
	}
	r.opReportMu.Lock()
	if r.opReported == nil {
		r.opReported = map[types.UID]operatorReport{}
	}
	r.opReported[c.UID] = sent
	r.opReportMu.Unlock()
	switch {
	case err == nil:
		// The cell logs and audits the change; no event at each start.
	case aerolapi.IsStatus(err, http.StatusNotFound), aerolapi.IsCode(err, upgradewire.ErrCodeClusterVersion):
		// A cell from before the route, or below the cluster version that
		// records it: it refuses no rollout for this operator either.
	default:
		r.event(c, corev1.EventTypeWarning, "OperatorVersionNotReported", fmt.Sprintf(
			"could not tell the cell this operator runs %s: %v. The cell starts no upgrade of this data plane until it knows; this operator tries again in %s", own, err, operatorReportWait(sent.fails)))
	}
}
