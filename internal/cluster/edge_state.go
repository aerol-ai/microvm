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

// ErrEdgeStateRateLimited refuses a post past the cell's limit.
var ErrEdgeStateRateLimited = errors.New("cluster: edge state posted too often")

const (
	edgeStateEvery = 10 * time.Second
	edgeStateBurst = 6
)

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
	prev  *edgedns.Report
	at    time.Time
	term  uint64
	limit *rate.Limiter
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
	if b.report != nil && b.term == term && sameEdgeReport(*b.report, r) {
		b.at = now
		return edgePut{}, nil
	}
	if b.limit == nil {
		b.limit = rate.NewLimiter(rate.Every(edgeStateEvery), edgeStateBurst)
	}
	if !b.limit.AllowN(now, 1) {
		return edgePut{}, ErrEdgeStateRateLimited
	}
	var prev *edgedns.Report
	if b.report != nil && b.term == term {
		prev = b.report
	}
	flip := prev != nil && b.prev != nil && sameEdgeReport(*b.prev, r)
	r.Addresses = slices.Clone(r.Addresses)
	b.report, b.prev, b.at, b.term = &r, prev, now, term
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

func sameEdgeReport(a, b edgedns.Report) bool {
	return a.Domain == b.Domain && slices.Equal(a.Addresses, b.Addresses) && a.DNS == b.DNS && a.CertNotAfterUnix == b.CertNotAfterUnix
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
