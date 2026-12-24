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
// to read, it sends once per process. A send that did not land is tried
// again after operatorReportRetry.

// operatorReportRetry is how long this operator waits before it sends the
// same release to a cell again: a read that still shows another version
// may trail the write, or the cell refused it.
const operatorReportRetry = 15 * time.Minute

// operatorRelease is the release this operator runs, as release.yml
// stamps it into internal/version ("dev" in a build it did not make).
// Tests replace it.
var operatorRelease = version.Version

// operatorReport is the last release this operator sent to one cell.
type operatorReport struct {
	version string
	at      time.Time
	ok      bool
}

// reportOperatorVersion sends this operator's release to a remote cell
// when the cell does not show it yet. ro is the rollout read (nil: the
// cell never had one). A failure stops nothing here: the cell's refusal
// is what holds a rollout back.
func (r *ClusterReconciler) reportOperatorVersion(ctx context.Context, c *v1.AerolCluster, api AerolAPI, ro *upgradewire.Rollout) {
	own := operatorRelease
	r.opReportMu.Lock()
	last := r.opReported[c.UID]
	r.opReportMu.Unlock()
	switch {
	case ro != nil && ro.OperatorVersion == own:
		return
	case ro == nil && last.ok && last.version == own:
		return
	case last.version == own && r.now().Sub(last.at) < operatorReportRetry:
		return
	}
	_, err := api.ReportOperatorVersion(ctx, own)
	r.opReportMu.Lock()
	if r.opReported == nil {
		r.opReported = map[types.UID]operatorReport{}
	}
	r.opReported[c.UID] = operatorReport{version: own, at: r.now(), ok: err == nil}
	r.opReportMu.Unlock()
	switch {
	case err == nil:
		// The cell logs and audits the change; no event at each start.
	case aerolapi.IsStatus(err, http.StatusNotFound), aerolapi.IsCode(err, upgradewire.ErrCodeClusterVersion):
		// A cell from before the route, or below the cluster version that
		// records it: it refuses no rollout for this operator either.
	default:
		r.event(c, corev1.EventTypeWarning, "OperatorVersionNotReported", fmt.Sprintf(
			"could not tell the cell this operator runs %s: %v. The cell starts no upgrade of this data plane until it knows; this operator tries again in %s", own, err, operatorReportRetry))
	}
}
