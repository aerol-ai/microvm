package cluster

import (
	"context"
	"encoding/base64"
	"errors"
	"expvar"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
)

// The held list (plans/cell-generation-id.md, section 11.4). After a
// restore, a worker holds every local sandbox the restored cell may have
// forgotten (restore_holds.go), and the leader freezes every row from
// before the restore (restored_frozen.go). Both wait for a decision that
// only the admin can make. This file is how the admin sees them in one
// place:
//
//	worker's open holds ─► opReportRestoreHolds ─► FSM: latest list per node
//	FSM rows still frozen, not in their owner's list ─► owner_gone | not_held
//	both ─► UnplacedRows (GET /v1/cluster/unplaced, aerolvm unplaced list)
//
// A report is the node's whole current list, so it replaces the last one,
// and a retry cannot add a row twice. It is skipped under any id but the
// cell's current one, so a list from before a newer restore never shows.

const (
	// opReportRestoreHolds is a node's held list. 74 is a placeholder,
	// after the cut-off register's 73 (#2131); it is set to the next free
	// one when this lands.
	opReportRestoreHolds opCode = 74

	// restoreHoldReportFSMOpsVersion is the build that applies
	// opReportRestoreHolds. The leader refuses the op until every Raft
	// server reports it, and a node does not send before. A placeholder
	// like the opcode: the next after the freeze's gate.
	restoreHoldReportFSMOpsVersion = 48

	// MaxRestoreHoldReportRows caps one node's list. The plan estimated
	// 10,000, but a command must fit the apply listener's 1 MiB body, and
	// a row with every field at its bound encodes to about 700 bytes
	// (TestRestoreHoldReportFitsTheApplyBody). Past the cap a node sends
	// its count and the first rows by sandbox id; the rest show once the
	// admin acts on those.
	MaxRestoreHoldReportRows = 1000

	// MaxRestoreHoldField bounds each string field of a row, so the cap
	// above bounds the command's size.
	MaxRestoreHoldField = 128
)

// The leader's reasons for a frozen row its owner does not list.
const (
	// UnplacedReasonOwnerGone: the owner is dead, removed or denied, or
	// the row is an orphan.
	UnplacedReasonOwnerGone = frozenReasonOwnerGone
	// UnplacedReasonNotHeld: the owner is alive and does not list the
	// row: it does not run that sandbox, or it has not reported yet.
	UnplacedReasonNotHeld = "not_held"
)

// Where a row of the list comes from.
const (
	UnplacedSourceNode = "node" // a hold the node reported
	UnplacedSourceCell = "cell" // a frozen row from the cell's own state
)

// ErrRestoreHoldReportInvalid is a report with a bad shape.
var ErrRestoreHoldReportInvalid = errors.New("cluster: invalid restore hold report")

// RestoreHoldReport carries opReportRestoreHolds: NodeID's open holds
// under Generation, the id it confirmed.
type RestoreHoldReport struct {
	NodeID     string `json:"node_id"`
	Generation string `json:"generation"`
	// Total is every open hold the node has under Generation; Rows the
	// first MaxRestoreHoldReportRows of them, by sandbox id. 0 clears the
	// node's list.
	Total int              `json:"total"`
	Rows  []RestoreHoldRow `json:"rows,omitempty"`
	// ReportedUnixNano is the sender's clock when it built the list.
	ReportedUnixNano int64 `json:"reported_unix_nano,omitempty"`
}

// RestoreHoldRow is one held sandbox, as its node sees it.
type RestoreHoldRow struct {
	SandboxID      string `json:"sandbox_id"`
	IncarnationID  string `json:"incarnation_id,omitempty"`
	OwnerRef       string `json:"owner_ref,omitempty"`
	Reason         string `json:"reason"`
	GenerationFrom string `json:"generation_from,omitempty"`
	CreatedUnix    int64  `json:"created_unix,omitempty"`
	HeldUnix       int64  `json:"held_unix"`
	Running        bool   `json:"running,omitempty"`
}

// RestoreHoldReportResult is the apply's answer.
type RestoreHoldReportResult struct {
	// Changed is false for a list the cell's id no longer matches, or an
	// empty one for a node with no list.
	Changed bool `json:"changed"`
}

// unchangedForActionLog: a report that changed no list changed nothing.
// A node's report carries no stamp today; the answer is fixed with the
// op, so a stamp added later logs the same on every server.
func (r RestoreHoldReportResult) unchangedForActionLog() bool { return !r.Changed }

func (r *RestoreHoldReport) validate() error {
	// An id with a space around it is refused, not trimmed: peerMayPropose
	// trims, but the map is keyed by the id as sent, so "wkr-1 " would be a
	// second list that the node's own empty list, the deny prune and the
	// admin's node filter never match.
	if r == nil || !trimmedID(r.NodeID) || !validCellGenerationID(r.Generation) {
		return ErrRestoreHoldReportInvalid
	}
	if len(r.Rows) > MaxRestoreHoldReportRows || r.Total < len(r.Rows) {
		return fmt.Errorf("%w: %d rows of %d, at most %d", ErrRestoreHoldReportInvalid, len(r.Rows), r.Total, MaxRestoreHoldReportRows)
	}
	if r.Total > 0 && len(r.Rows) == 0 {
		return fmt.Errorf("%w: %d holds and no rows", ErrRestoreHoldReportInvalid, r.Total)
	}
	seen := make(map[string]struct{}, len(r.Rows))
	for _, row := range r.Rows {
		if !trimmedID(row.SandboxID) || strings.TrimSpace(row.Reason) == "" {
			return fmt.Errorf("%w: row %q", ErrRestoreHoldReportInvalid, row.SandboxID)
		}
		for _, s := range []string{row.SandboxID, row.IncarnationID, row.OwnerRef, row.Reason, row.GenerationFrom} {
			if len(s) > MaxRestoreHoldField {
				return fmt.Errorf("%w: a field of %q is over %d bytes", ErrRestoreHoldReportInvalid, row.SandboxID, MaxRestoreHoldField)
			}
		}
		if _, dup := seen[row.SandboxID]; dup {
			return fmt.Errorf("%w: %s twice", ErrRestoreHoldReportInvalid, row.SandboxID)
		}
		seen[row.SandboxID] = struct{}{}
	}
	return nil
}

// trimmedID is a non-empty id with no space around it.
func trimmedID(id string) bool { return id != "" && id == strings.TrimSpace(id) }

func cloneRestoreHoldReport(r RestoreHoldReport) RestoreHoldReport {
	r.Rows = append([]RestoreHoldRow(nil), r.Rows...)
	return r
}

// applyReportRestoreHoldsLocked replaces the node's list. A list under
// another id than the current one is skipped: it was built against a
// history the cell no longer has. The same pass drops every list under an
// older id and every list of a denied node, so the map holds only what the
// admin's list can show. It reads only the command and the FSM.
func (f *placementFSM) applyReportRestoreHoldsLocked(cmd command) any {
	r := cmd.RestoreHoldReport
	if err := r.validate(); err != nil {
		return err
	}
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || cur.ID != r.Generation {
		return RestoreHoldReportResult{}
	}
	for id, have := range f.restoreHoldReports {
		if have.Generation != cur.ID || f.isNodeDenied(id) {
			delete(f.restoreHoldReports, id)
		}
	}
	if r.Total == 0 {
		if _, had := f.restoreHoldReports[r.NodeID]; !had {
			return RestoreHoldReportResult{}
		}
		delete(f.restoreHoldReports, r.NodeID)
		return RestoreHoldReportResult{Changed: true}
	}
	if f.restoreHoldReports == nil {
		f.restoreHoldReports = make(map[string]RestoreHoldReport)
	}
	f.restoreHoldReports[r.NodeID] = cloneRestoreHoldReport(*r)
	return RestoreHoldReportResult{Changed: true}
}

func (f *placementFSM) restoreHoldReportsSnapshotLocked() map[string]RestoreHoldReport {
	if len(f.restoreHoldReports) == 0 {
		return nil
	}
	out := make(map[string]RestoreHoldReport, len(f.restoreHoldReports))
	for id, r := range f.restoreHoldReports {
		out[id] = cloneRestoreHoldReport(r)
	}
	return out
}

func (f *placementFSM) restoreRestoreHoldReportsLocked(in map[string]RestoreHoldReport) {
	f.restoreHoldReports = make(map[string]RestoreHoldReport, len(in))
	for id, r := range in {
		f.restoreHoldReports[id] = cloneRestoreHoldReport(r)
	}
}

// restoreHoldReport is the node's list under the current id.
func (f *placementFSM) restoreHoldReport(nodeID string) (RestoreHoldReport, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	cur, ok := f.cellGenerationCurrentLocked()
	r, have := f.restoreHoldReports[nodeID]
	if !ok || !have || r.Generation != cur.ID {
		return RestoreHoldReport{}, false
	}
	return cloneRestoreHoldReport(r), true
}

// admitRestoreHoldReport refuses the report on the leader while a Raft
// server would not apply it.
func (c *Cluster) admitRestoreHoldReport(cmd command) error {
	if cmd.Op != opReportRestoreHolds {
		return nil
	}
	return c.raftServersSupport(restoreHoldReportFSMOpsVersion, "the restore hold report")
}

// RestoreHoldReportSupported reports whether a report can commit: every
// live control-plane member and every Raft server applies it.
func (c *Cluster) RestoreHoldReportSupported() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.gossip.controlPlaneAtLeast(restoreHoldReportFSMOpsVersion) &&
		c.raftServersSupport(restoreHoldReportFSMOpsVersion, "the restore hold report") == nil
}

// RestoreHoldReportSupported reports whether every live control-plane
// member applies the report. The leader checks the Raft servers.
func (a *Agent) RestoreHoldReportSupported() bool {
	if a == nil {
		return false
	}
	return a.gossip.controlPlaneAtLeast(restoreHoldReportFSMOpsVersion)
}

func restoreHoldReportCommand(nodeID string, r RestoreHoldReport) command {
	r.NodeID = nodeID
	return command{Op: opReportRestoreHolds, RestoreHoldReport: &r}
}

// ReportRestoreHolds proposes this server's list (a server that hosts
// sandboxes).
func (c *Cluster) ReportRestoreHolds(ctx context.Context, r RestoreHoldReport) error {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return fmt.Errorf("cluster: node holds no placement state")
	}
	return c.applyCommand(ctx, restoreHoldReportCommand(c.nodeID, r))
}

// ReportRestoreHolds proposes this worker's list; the leader takes it only
// for the worker's own node id (peerMayPropose).
func (a *Agent) ReportRestoreHolds(ctx context.Context, r RestoreHoldReport) error {
	if a == nil {
		return fmt.Errorf("cluster: agent is not configured")
	}
	return a.applyCommand(ctx, restoreHoldReportCommand(a.nodeID, r))
}

// UnplacedRow is one row of the admin's list.
type UnplacedRow struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id,omitempty"`
	// NodeID is the node that holds it (UnplacedSourceNode) or that the
	// frozen row names (UnplacedSourceCell).
	NodeID string `json:"node_id"`
	Reason string `json:"reason"`
	Source string `json:"source"`
	// OwnerRef and Team are the sandbox's tenant and team, when known.
	OwnerRef string `json:"owner_ref,omitempty"`
	Team     string `json:"team,omitempty"`
	// PlacedOn, PlacementVersion and PlacementIncarnationID are the
	// cell's row for the sandbox, when it has one: where the cell places
	// it, and what a keep compares (11.5, CutoffKeepExpect). Version 0 and
	// no incarnation mean the cell has no row.
	PlacedOn               string `json:"placed_on,omitempty"`
	PlacementVersion       uint64 `json:"placement_version,omitempty"`
	PlacementIncarnationID string `json:"placement_incarnation_id,omitempty"`
	GenerationFrom         string `json:"generation_from,omitempty"`
	CreatedUnix            int64  `json:"created_unix,omitempty"`
	HeldUnix               int64  `json:"held_unix,omitempty"`
	Running                bool   `json:"running,omitempty"`
}

// UnplacedFilter narrows the list. Empty fields match every row.
type UnplacedFilter struct {
	NodeID string
	Reason string
	// After is the last page's Next; Limit the page size (default
	// DefaultUnplacedPage, at most MaxUnplacedPage).
	After string
	Limit int
}

// UnplacedList is one page of the admin's list.
type UnplacedList struct {
	// Generation is the cell's current id; empty when it has none.
	Generation string `json:"generation,omitempty"`
	// Restored is true when that id is a restore's: only then can a row
	// be frozen.
	Restored bool          `json:"restored"`
	Rows     []UnplacedRow `json:"rows"`
	// Unlisted is, per node, the holds past its report's cap. The node
	// lists them once the admin acts on the first ones.
	Unlisted map[string]int `json:"unlisted,omitempty"`
	// Next is the cursor of the next page; empty on the last.
	Next string `json:"next,omitempty"`
}

const (
	DefaultUnplacedPage = 500
	MaxUnplacedPage     = 5000
)

// ErrUnplacedCursor is a cursor this server did not make.
var ErrUnplacedCursor = errors.New("cluster: invalid unplaced list cursor")

func unplacedKey(r UnplacedRow) string { return r.SandboxID + "\x00" + r.NodeID }

// UnplacedRows is the admin's list from this server's FSM: every node's
// reported holds under the current id, and every frozen row its owner does
// not list. Any server answers; a follower is at most a few entries
// behind, and a keep compares what it showed (11.5).
func (c *Cluster) UnplacedRows(_ context.Context, filter UnplacedFilter) (UnplacedList, error) {
	if c == nil || c.fsm == nil {
		return UnplacedList{Rows: []UnplacedRow{}}, nil
	}
	after := ""
	if filter.After != "" {
		raw, err := base64.RawURLEncoding.DecodeString(filter.After)
		if err != nil {
			return UnplacedList{}, ErrUnplacedCursor
		}
		after = string(raw)
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultUnplacedPage
	}
	limit = min(limit, MaxUnplacedPage)

	view := c.fsm.unplacedView(filter.NodeID)
	out := UnplacedList{Generation: view.current.ID, Restored: view.restored, Rows: []UnplacedRow{}}
	var rows []UnplacedRow
	// Rows up to the cursor are left out before the sort, so a later page
	// sorts only what is after it.
	keep := func(r UnplacedRow) {
		if (filter.NodeID == "" || r.NodeID == filter.NodeID) && (filter.Reason == "" || r.Reason == filter.Reason) &&
			unplacedKey(r) > after {
			rows = append(rows, r)
		}
	}
	listed := make(map[string]struct{})
	for _, rep := range view.reports {
		if c.fsm.isNodeDenied(rep.NodeID) {
			continue
		}
		if extra := rep.Total - len(rep.Rows); extra > 0 && (filter.NodeID == "" || filter.NodeID == rep.NodeID) {
			if out.Unlisted == nil {
				out.Unlisted = map[string]int{}
			}
			out.Unlisted[rep.NodeID] = extra
		}
		for _, h := range rep.Rows {
			listed[h.SandboxID+"\x00"+rep.NodeID] = struct{}{}
			r := UnplacedRow{
				SandboxID: h.SandboxID, IncarnationID: h.IncarnationID, NodeID: rep.NodeID,
				Reason: h.Reason, Source: UnplacedSourceNode, OwnerRef: h.OwnerRef,
				Team: models.TeamOfOwnerRef(h.OwnerRef), GenerationFrom: h.GenerationFrom,
				CreatedUnix: h.CreatedUnix, HeldUnix: h.HeldUnix, Running: h.Running,
			}
			if p, ok := view.placed[h.SandboxID]; ok {
				r.PlacedOn, r.PlacementVersion, r.PlacementIncarnationID = p.OwnerNodeID, p.Version, p.IncarnationID
			}
			keep(r)
		}
	}
	// One reason per owner: the rows of one node share it, and each
	// lookup takes the gossip index's lock.
	reasons := make(map[string]string)
	for _, p := range view.frozen {
		node := frozenRowNode(p.OwnerNodeID, p.OrphanedOwnerNodeID)
		if _, held := listed[p.SandboxID+"\x00"+node]; held {
			continue
		}
		reason, ok := reasons[p.OwnerNodeID]
		if !ok {
			reason = c.frozenOwnerReason(p.OwnerNodeID)
			if reason != frozenReasonOwnerGone {
				reason = UnplacedReasonNotHeld
			}
			reasons[p.OwnerNodeID] = reason
		}
		keep(UnplacedRow{
			SandboxID: p.SandboxID, IncarnationID: p.IncarnationID, NodeID: node,
			Reason: reason, Source: UnplacedSourceCell, OwnerRef: p.OwnerRef,
			Team: models.TeamOfOwnerRef(p.OwnerRef), PlacedOn: p.OwnerNodeID,
			PlacementVersion: p.Version, PlacementIncarnationID: p.IncarnationID,
			GenerationFrom: view.current.From,
		})
	}
	sort.Slice(rows, func(i, j int) bool { return unplacedKey(rows[i]) < unplacedKey(rows[j]) })
	end := min(limit, len(rows))
	out.Rows = append(out.Rows, rows[:end]...)
	if end < len(rows) {
		out.Next = base64.RawURLEncoding.EncodeToString([]byte(unplacedKey(rows[end-1])))
	}
	return out, nil
}

// frozenRowNode is the node a frozen row names: its owner, or the owner an
// orphan had.
func frozenRowNode(owner, orphanedOwner string) string {
	if owner != "" {
		return owner
	}
	return orphanedOwner
}

// unplacedCellRow is what the list shows of a cell row. The view copies
// this much of a Placement, never the whole row: it is read under the
// FSM's read lock, and a restored cell can hold 100k frozen rows (#2189
// review, P3-2).
type unplacedCellRow struct {
	SandboxID           string
	IncarnationID       string
	OwnerNodeID         string
	OrphanedOwnerNodeID string
	OwnerRef            string
	Version             uint64
}

func newUnplacedCellRow(p Placement) unplacedCellRow {
	return unplacedCellRow{
		SandboxID: p.SandboxID, IncarnationID: p.IncarnationID, OwnerNodeID: p.OwnerNodeID,
		OrphanedOwnerNodeID: p.OrphanedOwnerNodeID, OwnerRef: p.OwnerRef, Version: p.Version,
	}
}

// unplacedView is the FSM's part of the list, read under one lock.
type unplacedView struct {
	current  CellGeneration
	restored bool
	reports  []RestoreHoldReport
	// placed is the cell's row for each reported sandbox.
	placed map[string]unplacedCellRow
	// frozen is every frozen row that is not a reservation or a delete in
	// flight (each has its own op that ends it), on the node asked for.
	frozen []unplacedCellRow
}

// frozenListedLocked reports whether the list shows p from the cell: a
// frozen row that is not a reservation or a delete in flight.
func (f *placementFSM) frozenListedLocked(p Placement) bool {
	return !p.IsReserved() && !p.IsDeleting() && f.restoredFrozenLocked(p)
}

// unplacedView reads the lists and the frozen rows for one page. With a
// node, it copies only that node's.
func (f *placementFSM) unplacedView(node string) unplacedView {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var v unplacedView
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok {
		return v
	}
	v.current, v.restored = cur, cur.cuts()
	v.placed = make(map[string]unplacedCellRow)
	for id, r := range f.restoreHoldReports {
		if r.Generation != cur.ID || (node != "" && id != node) {
			continue
		}
		v.reports = append(v.reports, cloneRestoreHoldReport(r))
		for _, h := range r.Rows {
			if p, ok := f.placements[h.SandboxID]; ok {
				v.placed[h.SandboxID] = newUnplacedCellRow(p)
			}
		}
	}
	if !v.restored {
		return v
	}
	for _, p := range f.placements {
		if !f.frozenListedLocked(p) || (node != "" && frozenRowNode(p.OwnerNodeID, p.OrphanedOwnerNodeID) != node) {
			continue
		}
		v.frozen = append(v.frozen, newUnplacedCellRow(p))
	}
	return v
}

// frozenCount is the gauge's read: the frozen rows counted by owner under
// the lock, so it copies nothing per row and holds Apply up for one pass.
type frozenCount struct {
	generation string
	byOwner    map[string]int
	// orphans is how many are in the failover backlog.
	orphans int
}

func (f *placementFSM) restoredFrozenCount() frozenCount {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var n frozenCount
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || !cur.cuts() {
		return n
	}
	n.generation = cur.ID
	for id, p := range f.placements {
		if !f.frozenListedLocked(p) {
			continue
		}
		if n.byOwner == nil {
			n.byOwner = make(map[string]int)
		}
		n.byOwner[p.OwnerNodeID]++
		if _, ok := f.orphanedRecoveryKeys[id]; ok {
			n.orphans++
		}
	}
	return n
}

// restoredFrozenCounts is the frozen rows by reason, for the gauge: the
// same rows the list shows from the cell, whether or not their owner
// lists them.
func (c *Cluster) restoredFrozenCounts() map[string]int {
	out, _ := c.restoredFrozenCountsUnder()
	return out
}

// restoredFrozenCountsUnder is restoredFrozenCounts and the cell id they
// are frozen under. The reason is found per owner, after the lock.
func (c *Cluster) restoredFrozenCountsUnder() (map[string]int, string) {
	out := map[string]int{frozenReasonOwnerGone: 0, frozenReasonFrozen: 0}
	if c == nil || c.fsm == nil {
		return out, ""
	}
	n := c.fsm.restoredFrozenCount()
	failoverRecoveryFrozen.Set(int64(n.orphans))
	for owner, k := range n.byOwner {
		if c.frozenOwnerReason(owner) == frozenReasonOwnerGone {
			out[frozenReasonOwnerGone] += k
		} else {
			out[frozenReasonFrozen] += k
		}
	}
	return out, n.generation
}

// restoredFrozenGaugeEvery is how often each server counts its frozen rows.
// A count scans every row, but only while the cell's id is a restore's.
// Every server counts, not only the leader, so the gauge has no gap when
// the leader changes, and an alert's "for" clause does not restart.
var restoredFrozenGaugeEvery = time.Minute

// restoredFrozenRowsGauge is the frozen rows by reason (owner_gone,
// frozen), from this server's FSM.
var restoredFrozenRowsGauge = expvar.NewMap("aerolvm_cluster_restored_frozen_rows")

// restoredFrozenOldest is how long this server has counted frozen rows
// under the cell's current id, in seconds, and 0 with none: the alert's
// clock. The FSM keeps no wall time, so the age starts when this server
// first counts them. A restore starts every server again, so that is the
// restore, within a tick. The alert takes the largest age of all servers,
// so a restart of one server does not start it again.
var restoredFrozenOldest = expvar.NewInt("aerolvm_cluster_restored_frozen_oldest_seconds")

// restoredFrozenSeen is the first count of frozen rows under one id.
type restoredFrozenSeen struct {
	mu    sync.Mutex
	gen   string
	since time.Time
}

// age moves the first-seen time on: a new id, or no frozen rows, starts
// it again.
func (s *restoredFrozenSeen) age(gen string, frozen bool, now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !frozen {
		s.gen, s.since = "", time.Time{}
		return 0
	}
	if s.gen != gen || s.since.IsZero() {
		s.gen, s.since = gen, now
	}
	return now.Sub(s.since)
}

func (c *Cluster) publishRestoredFrozenRows() {
	counts, gen := c.restoredFrozenCountsUnder()
	total := 0
	for reason, n := range counts {
		v := new(expvar.Int)
		v.Set(int64(n))
		restoredFrozenRowsGauge.Set(reason, v)
		total += n
	}
	if c != nil {
		restoredFrozenOldest.Set(int64(c.restoredFrozenSeen.age(gen, total > 0, time.Now()) / time.Second))
	}
}

// startRestoredFrozenGauge counts at start and then on every tick.
func (c *Cluster) startRestoredFrozenGauge() {
	ctx, cancel := context.WithCancel(context.Background())
	c.restoredFrozenGaugeStop = cancel
	go func() {
		t := time.NewTicker(restoredFrozenGaugeEvery)
		defer t.Stop()
		c.publishRestoredFrozenRows()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				c.publishRestoredFrozenRows()
			}
		}
	}()
}
