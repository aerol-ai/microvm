package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"expvar"
	"fmt"
	"slices"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/models"
)

// The held list's sender (plans/cell-generation-id.md, section 11.4). Every
// restoreHoldReportEvery a node reads its open holds and, when the list
// changed since the cell last took it, sends the whole list
// (opReportRestoreHolds), which replaces the last one. So it sends at most
// once a tick, and a quiet node sends nothing.
//
// A node with no holds sends nothing either, with one exception: after a
// start, if it ever held a row under the current id, it sends one empty
// list. A list it sent before a crash would otherwise stay in the cell
// after the holds it named ended. Hold rows are closed, never deleted, so
// "ever held under this id" is a store read.

// restoreHoldReportClient is the cluster client of a node that holds
// sandboxes: a worker's Agent, or a server that hosts them.
type restoreHoldReportClient interface {
	CellGeneration() string
	RestoreHoldReportSupported() bool
	ReportRestoreHolds(ctx context.Context, r cluster.RestoreHoldReport) error
}

// restoreHoldReportEvery is the tick: the plan's "at most once every 30 s
// per node". A var for tests.
var restoreHoldReportEvery = 30 * time.Second

var (
	// restoreHoldOldest is the age of this node's oldest open hold, in
	// seconds; 0 with none. SandboxdRestoreHoldsWaiting reads it.
	restoreHoldOldest = expvar.NewInt("aerolvm_cluster_restore_hold_oldest_seconds")
	// restoreHoldReports counts the ticks that sent a list, or could not,
	// by outcome: sent, store, version (the control plane does not apply
	// the report yet), send.
	restoreHoldReports = expvar.NewMap("aerolvm_cluster_restore_hold_reports_total")
)

// restoreHoldReporter is what this process knows the cell holds for it.
type restoreHoldReporter struct {
	// known is true once the cell took a list from this process (or the
	// node never held a row under gen): then digest is that list.
	known  bool
	gen    string
	digest string
}

func (s *Service) runRestoreHoldReport(ctx context.Context, c restoreHoldReportClient) {
	t := time.NewTicker(restoreHoldReportEvery)
	defer t.Stop()
	var st restoreHoldReporter
	s.restoreHoldReportTick(ctx, c, &st, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			s.restoreHoldReportTick(ctx, c, &st, now)
		}
	}
}

// restoreHoldReportTick sends the list when it changed. A failure changes
// nothing: the next tick tries again.
func (s *Service) restoreHoldReportTick(ctx context.Context, c restoreHoldReportClient, st *restoreHoldReporter, now time.Time) {
	holds, err := s.store.OpenRestoreHolds(ctx)
	if err != nil {
		restoreHoldReports.Add("store", 1)
		return
	}
	publishRestoreHoldOldest(holds, now)
	gen := c.CellGeneration()
	if gen == "" {
		return
	}
	// A hold of an older id waits for this node's confirm of the newer
	// one, which writes it again under that id; until then it is not part
	// of this id's list.
	holds = slices.DeleteFunc(holds, func(h store.RestoreHold) bool { return h.GenerationTo != gen })
	if st.gen != gen {
		*st = restoreHoldReporter{gen: gen}
	}
	if len(holds) == 0 && !st.known {
		ever, err := s.store.RestoreHoldsUnder(ctx, gen)
		if err != nil {
			restoreHoldReports.Add("store", 1)
			return
		}
		if !ever {
			st.known, st.digest = true, restoreHoldDigest(gen, 0, nil)
			return
		}
	}
	report, err := s.restoreHoldReport(ctx, gen, holds, now)
	if err != nil {
		restoreHoldReports.Add("store", 1)
		return
	}
	digest := restoreHoldDigest(gen, report.Total, report.Rows)
	if st.known && st.digest == digest {
		return
	}
	if !c.RestoreHoldReportSupported() {
		restoreHoldReports.Add("version", 1)
		return
	}
	if err := c.ReportRestoreHolds(ctx, report); err != nil {
		restoreHoldReports.Add("send", 1)
		if s.logger != nil {
			s.logger.Warn("cluster: restore hold list not sent; will retry", "holds", report.Total, "error", err)
		}
		return
	}
	restoreHoldReports.Add("sent", 1)
	st.known, st.digest = true, digest
}

// restoreHoldReport builds the list: every hold counted, the first
// cluster.MaxRestoreHoldReportRows listed (holds come by sandbox id), each
// with what the node knows of the sandbox. It reads the listed sandboxes
// only: every tick with a hold open builds the list, since a sandbox that
// starts or stops changes it, and reading every row on the node each time
// cost a whole-table read for a handful of holds (#2213).
func (s *Service) restoreHoldReport(ctx context.Context, gen string, holds []store.RestoreHold, now time.Time) (cluster.RestoreHoldReport, error) {
	report := cluster.RestoreHoldReport{Generation: gen, Total: len(holds), ReportedUnixNano: now.UnixNano()}
	if len(holds) == 0 {
		return report, nil
	}
	listed := holds[:min(len(holds), cluster.MaxRestoreHoldReportRows)]
	ids := make([]string, len(listed))
	for i, h := range listed {
		ids[i] = h.SandboxID
	}
	local, err := s.store.HeldSandboxes(ctx, ids)
	if err != nil {
		return report, err
	}
	for _, h := range listed {
		row := cluster.RestoreHoldRow{
			SandboxID: h.SandboxID, IncarnationID: fitHoldField(h.IncarnationID), Reason: h.Reason,
			GenerationFrom: fitHoldField(h.GenerationFrom), HeldUnix: h.HeldAt.Unix(),
		}
		if sb, ok := local[h.SandboxID]; ok {
			row.OwnerRef = fitHoldField(sb.OwnerRef)
			row.CreatedUnix = sb.CreatedAt.Unix()
			row.Running = sb.Status == models.SandboxStatusStarted
		}
		report.Rows = append(report.Rows, row)
	}
	return report, nil
}

// fitHoldField drops a value over the report's field bound: it is shown to
// the admin, never matched on, and a row with it would refuse the whole
// list.
func fitHoldField(v string) string {
	if len(v) > cluster.MaxRestoreHoldField {
		return ""
	}
	return v
}

// restoreHoldDigest names a list, to tell whether it changed. The sender's
// clock is not in it.
func restoreHoldDigest(gen string, total int, rows []cluster.RestoreHoldRow) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00", gen, total)
	for _, r := range rows {
		fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d\x00%t\x00",
			r.SandboxID, r.IncarnationID, r.OwnerRef, r.Reason, r.GenerationFrom, r.CreatedUnix, r.HeldUnix, r.Running)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func publishRestoreHoldOldest(holds []store.RestoreHold, now time.Time) {
	var oldest time.Time
	for _, h := range holds {
		if oldest.IsZero() || h.HeldAt.Before(oldest) {
			oldest = h.HeldAt
		}
	}
	if oldest.IsZero() {
		restoreHoldOldest.Set(0)
		return
	}
	restoreHoldOldest.Set(int64(max(now.Sub(oldest), 0) / time.Second))
}
