package cluster

import (
	"errors"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/aerol-ai/microvm/pkg/edgedns"
)

// The edge state report on a remote cell (plans/managed-sandbox-plane.md
// Phase 6 item 2, errata E-3; pkg/edgedns report.go). The data plane's
// gateways send it, each as itself over its link session, every 5 minutes
// and on each change (#2268, edge_state_link.go); Aerol's fleet manager
// reads it. This file keeps the last one.
//
// The leader keeps it in memory, never in Raft and never in the store. A
// report is a status the gateways send again within 5 minutes, so it
// needs no log entry, and Raft would replay every post on every server for
// nothing. Each report is stamped with the term it came in, and a read
// gives it only while this server still leads in that term. So after a
// leader change, and after a restart (a 1-server cell included), there is
// none until a gateway's next send. The fleet manager reads "none" as
// "not known", never as "remove the records".
//
// One limiter per cell: a cell serves one data plane (D2). It takes a
// change every 10 seconds on average, with room for 6 at once (a few
// changes in a row). Every gateway sends the same report, so a report that
// changes nothing spends none of it: it only says the report still holds
// (#2268 review P3). A cell with any number of gateways then spends the
// limit once per change.
//
// The operator numbers its reports (edgedns.Report.Generation). For
// edgeStaleGrace after the leader takes one, or gets the one it holds
// with a higher number, it drops an older one: a gateway the kubelet has
// not given the new file yet (#2311). A newer
// report that says what the one before the last said is the operator's
// own change, never a flip.

// ErrEdgeStateRateLimited refuses a post past the cell's limit.
var ErrEdgeStateRateLimited = errors.New("cluster: edge state posted too often")

// ErrEdgeReportStale refuses a report older (edgedns.Report.Generation)
// than the one the leader took less than edgeStaleGrace ago.
var ErrEdgeReportStale = errors.New("cluster: the edge state report is older than the one this leader holds")

const (
	edgeStateEvery = 10 * time.Second
	edgeStateBurst = 6
)

// edgeStaleGrace is how long after the leader takes a report it drops
// an older one (#2311). The kubelet swaps a changed ConfigMap into each
// gateway at its own time, a minute or two apart: a gateway that still has
// the report before the last sends it on its 5-minute resend, or to a new
// leader, and without this the kept report went back to it, and then
// forward again, each counted as a flip. Past the grace an older report is
// taken as before. A ConfigMap made again from nothing, or a second data
// plane, is then not shut out for good: the second data plane's reports
// still flip the kept one, and the flips counter still shows it.
var edgeStaleGrace = 3 * time.Minute

// EdgeStates is a server's read of the edge state report. It works only
// on the leader (ErrNotLeader elsewhere): the API forwards there.
type EdgeStates interface {
	// EdgeState is the report this leader holds, or none.
	EdgeState() (edgedns.ReportState, error)
}

// edgeStateBox is the leader's last report. The zero value is ready.
type edgeStateBox struct {
	mu     sync.Mutex
	report *edgedns.Report
	// prev is the report before report, in the same term: a change back
	// to it is a flip.
	prev *edgedns.Report
	// at is when a gateway last sent report; since is when the leader
	// took it (a repeat does not move it): edgeStaleGrace runs from there.
	at, since time.Time
	term      uint64
	limit     *rate.Limiter
}

// edgePut is what one put did.
type edgePut struct {
	// changed: the leader holds a report it did not hold before.
	changed bool
	// flip: the change is back to the report before the last one, as two
	// data planes that report at once would make (#2268 design section 7).
	flip bool
}

func (b *edgeStateBox) put(leading bool, term uint64, now time.Time, r edgedns.Report) (edgePut, error) {
	if !leading {
		return edgePut{}, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	var prev *edgedns.Report
	if b.report != nil && b.term == term {
		prev = b.report
	}
	switch {
	case prev != nil && sameEdgeReport(*prev, r):
		b.at = now
		// The operator wrote this report again after a change between
		// (X1, X2, X1 in one kubelet swap): hold the new generation, from
		// now, so X2 from a gateway behind is older. A repeat of the same
		// generation, which every gateway sends, moves neither (#2317
		// review).
		if olderEdgeReport(*prev, r) {
			prev.Generation, b.since = r.Generation, now
		}
		return edgePut{}, nil
	// Before the limit: like a repeat, a stale report changes nothing.
	case prev != nil && olderEdgeReport(r, *prev) && now.Sub(b.since) < edgeStaleGrace:
		return edgePut{}, ErrEdgeReportStale
	}
	if b.limit == nil {
		b.limit = rate.NewLimiter(rate.Every(edgeStateEvery), edgeStateBurst)
	}
	if !b.limit.AllowN(now, 1) {
		return edgePut{}, ErrEdgeStateRateLimited
	}
	// A report the operator wrote after the one held is a change of its
	// own, even when it says what the one before said again.
	flip := prev != nil && b.prev != nil && sameEdgeReport(*b.prev, r) && !olderEdgeReport(*prev, r)
	r.Addresses = slices.Clone(r.Addresses)
	b.report, b.prev, b.at, b.since, b.term = &r, prev, now, now, term
	edgeReportChanges.Add(1)
	if flip {
		edgeReportFlips.Add(1)
	}
	return edgePut{changed: true, flip: flip}, nil
}

func (b *edgeStateBox) get(leading bool, term uint64) (edgedns.ReportState, error) {
	if !leading {
		return edgedns.ReportState{}, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.report == nil || b.term != term {
		return edgedns.ReportState{}, nil
	}
	rep, at := *b.report, b.at
	rep.Addresses = slices.Clone(rep.Addresses)
	return edgedns.ReportState{Report: &rep, ReceivedAt: &at}, nil
}

// sameEdgeReport: a and b say the same. Generation is left out: it says
// when the operator wrote a report, not what it says.
func sameEdgeReport(a, b edgedns.Report) bool {
	return a.Domain == b.Domain && slices.Equal(a.Addresses, b.Addresses) && a.DNS == b.DNS && a.CertNotAfterUnix == b.CertNotAfterUnix
}

// olderEdgeReport: the operator wrote a before b. A report with no
// generation (an operator from before #2311) is older than none.
func olderEdgeReport(a, b edgedns.Report) bool {
	return a.Generation != 0 && b.Generation != 0 && a.Generation < b.Generation
}

// PutEdgeState keeps r, which the caller already checked: the leader's
// side of a gateway's report (edge_state_link.go).
func (c *Cluster) PutEdgeState(r edgedns.Report) (changed bool, err error) {
	p, err := c.putEdgeState(r)
	return p.changed, err
}

func (c *Cluster) putEdgeState(r edgedns.Report) (edgePut, error) {
	leading, term := c.leaderTerm()
	return c.edge.put(leading, term, time.Now(), r)
}

// EdgeState implements EdgeStates.
func (c *Cluster) EdgeState() (edgedns.ReportState, error) {
	leading, term := c.leaderTerm()
	return c.edge.get(leading, term)
}
