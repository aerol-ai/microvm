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
// Phase 6 item 2, errata E-3; pkg/edgedns report.go). The customer's
// operator posts it every 5 minutes and on each change; Aerol's fleet
// manager reads it. The API checks a report (pkg/api/v1 edge_state.go);
// this file keeps the last one.
//
// The leader keeps it in memory, never in Raft and never in the store. A
// report is a status the operator sends again within 5 minutes, so it
// needs no log entry, and Raft would replay every post on every server for
// nothing. Each report is stamped with the term it came in, and a read
// gives it only while this server still leads in that term. So after a
// leader change, and after a restart (a 1-server cell included), there is
// none until the operator's next post. The fleet manager reads "none" as
// "not known", never as "remove the records".
//
// One limiter per cell: a cell serves one data plane (D2), so its operator
// is the only one that posts. It takes a post every 10 seconds on average,
// with room for 6 at once (a few changes in a row, the operator's retries).
// The operator needs one every 5 minutes, plus one per change.

// ErrEdgeStateRateLimited refuses a post past the cell's limit.
var ErrEdgeStateRateLimited = errors.New("cluster: edge state posted too often")

const (
	edgeStateEvery = 10 * time.Second
	edgeStateBurst = 6
)

// EdgeStates is a server's side of the edge state report. Both calls work
// only on the leader (ErrNotLeader elsewhere): the API forwards there.
type EdgeStates interface {
	// PutEdgeState keeps r, which the API already checked. changed is
	// false when this leader already holds the same report.
	PutEdgeState(r edgedns.Report) (changed bool, err error)
	// EdgeState is the report this leader holds, or none.
	EdgeState() (edgedns.ReportState, error)
}

// edgeStateBox is the leader's last report. The zero value is ready.
type edgeStateBox struct {
	mu     sync.Mutex
	report *edgedns.Report
	at     time.Time
	term   uint64
	limit  *rate.Limiter
}

func (b *edgeStateBox) put(leading bool, term uint64, now time.Time, r edgedns.Report) (bool, error) {
	if !leading {
		return false, ErrNotLeader
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit == nil {
		b.limit = rate.NewLimiter(rate.Every(edgeStateEvery), edgeStateBurst)
	}
	if !b.limit.AllowN(now, 1) {
		return false, ErrEdgeStateRateLimited
	}
	changed := b.report == nil || b.term != term || !sameEdgeReport(*b.report, r)
	r.Addresses = slices.Clone(r.Addresses)
	b.report, b.at, b.term = &r, now, term
	return changed, nil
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

// PutEdgeState implements EdgeStates.
func (c *Cluster) PutEdgeState(r edgedns.Report) (bool, error) {
	leading, term := c.leaderTerm()
	return c.edge.put(leading, term, time.Now(), r)
}

// EdgeState implements EdgeStates.
func (c *Cluster) EdgeState() (edgedns.ReportState, error) {
	leading, term := c.leaderTerm()
	return c.edge.get(leading, term)
}
