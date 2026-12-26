package cluster

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/google/btree"
	"github.com/hashicorp/raft"

	"github.com/aerol-ai/microvm/internal/config"
)

// Delete proofs that wait for their nodes (BYOC Phase 3 item 7, ER20;
// plans/cell-generation-id.md section 12).
//
// A post-delete record (AuditACL) is the proof a returning node needs to
// destroy a local copy the cell no longer places (service
// settleUnplacedRow). A record lives SB_AUDIT_DELETED_GRACE (1 h), and at
// most SB_AUDIT_DELETED_INDEX_MAX (100,000) are kept, oldest first out. A
// busy cell passes that cap in minutes, so a worker cut off for longer
// than that finds no proof for the sandboxes users deleted meanwhile: a
// copy younger than the grace is placed again (the deleted sandbox comes
// back), and after a restore an older one waits for the admin.
//
// In a remote cell a delete keeps its record until every node that may
// still hold a copy has said the copy is gone, or has been deleted from
// the cell:
//
//	opDelete, stamped AwaitOwnerConfirm by the leader
//	    └─► record.AwaitNodes = the owner, the orphaned owner and the owner history
//	                            minus the proposer (it destroyed its own copy first)
//	                            minus nodes the cell has deleted
//	a node's Reconcile pass ─► DeleteProofsAwaiting (its own) ─► no copy of that lifetime here
//	    └─► opConfirmDestroyed ─► the node leaves AwaitNodes
//	opDenyNode(n) ─► n leaves its first denyReleaseBatch records' AwaitNodes
//	    └─► the leader's tick: opConfirmDestroyed for n, ForDenied, a page a write
//	        (the apply takes it only while n is denied)
//
// A record with AwaitNodes sits outside the grace and the cap: the prune
// and the eviction never see it, and a lookup finds it past its expiry.
// When its last node leaves it becomes an ordinary record again, with its
// first expiry, so the next prune takes it once that has passed. At most
// SB_AUDIT_DELETED_AWAIT_MAX wait at once; past that a delete keeps an
// ordinary record, and SandboxdDeleteProofsAtCap fires.
//
// Flat clusters keep today's rule (D11): only a leader that serves remote
// nodes sets the flag. Apply reads only the entry and the FSM (the active
// version, the row, the deny set), so every server and every replay keep
// the same records. Below deleteProofAwaitFSMOpsVersion the flag and the
// confirm change nothing: a server on an older build ignores both.

const (
	// opConfirmDestroyed is a node's word that it holds no copy of some
	// deleted lifetimes.
	opConfirmDestroyed opCode = 76

	// deleteProofAwaitFSMOpsVersion is the build that keeps a record for
	// its nodes and applies opConfirmDestroyed. The leader sets the flag
	// and takes the confirm only once the cell's active version is this.
	deleteProofAwaitFSMOpsVersion = 50

	// MaxDestroyedConfirmRows bounds one confirm and one page of the read.
	MaxDestroyedConfirmRows = 500

	// PublicInternalDeleteProofsPath serves a node the records that wait
	// for it. The server answers for the caller's mTLS identity only.
	PublicInternalDeleteProofsPath = "/v1/cluster/internal/delete-proofs"
)

// deleteProofAwaitCap is this server's SB_AUDIT_DELETED_AWAIT_MAX, for
// the cap gauge; New sets it. The cap that counts is the one the leader
// stamps into each delete (command.AuditAwaitMax), so every server
// applies the same one. The gauge still shows this server's own value,
// not the last one stamped: that would need the apply to keep it, and a
// restarted server would show nothing until the next delete. So the docs
// ask for the same value on every server, and the half and full alerts
// are right only then. There are about as many waiting records as the
// sandboxes deleted while their node was away, so reaching the cap means
// nodes left without `aerolvm delete node`.
var deleteProofAwaitCap atomic.Int64

// defaultAwaitMax is the cap of an entry that carries none. It is part of
// the apply, so it is frozen: every build applies such an entry the same.
// Do not follow config.DefaultAuditDeletedAwaitMax if that ever moves.
const defaultAwaitMax = 100_000

func init() { deleteProofAwaitCap.Store(config.DefaultAuditDeletedAwaitMax) }

// awaitMaxOf is the cap an entry applies: the one the leader stamped, or
// the default for an entry that set the flag with none.
func awaitMaxOf(cmd command) int64 {
	if cmd.AuditAwaitMax > 0 {
		return cmd.AuditAwaitMax
	}
	return defaultAwaitMax
}

// ErrDestroyedConfirmInvalid is a confirm with a bad shape.
var ErrDestroyedConfirmInvalid = errors.New("cluster: invalid destroyed confirm")

// ErrDestroyedConfirmNotDenied refuses a release for a node the cell has
// not deleted (DestroyedConfirm.ForDenied).
var ErrDestroyedConfirmNotDenied = errors.New("cluster: a release of a deleted node's delete records names a node that is not deleted")

// DestroyedConfirm carries opConfirmDestroyed: NodeID holds no copy of
// any of these lifetimes.
type DestroyedConfirm struct {
	NodeID string         `json:"node_id"`
	Rows   []DestroyedRow `json:"rows"`
	// ForDenied marks the leader's release of a deleted node's records,
	// in that node's name (ReleaseDeniedDeleteProofs). The apply takes it
	// only while NodeID is denied in the FSM at that entry, so every
	// replica and every replay agrees; for a live node it is refused and
	// changes nothing. A peer cannot send it (peerMayPropose).
	ForDenied bool `json:"for_denied,omitempty"`
}

// DestroyedRow is one deleted lifetime.
type DestroyedRow struct {
	SandboxID     string `json:"sandbox_id"`
	IncarnationID string `json:"incarnation_id"`
}

// DestroyedConfirmResult is the apply's answer.
type DestroyedConfirmResult struct {
	Confirmed int `json:"confirmed"`
	Skipped   int `json:"skipped"`
}

// unchangedForActionLog: a confirm that took no node off a record changed
// nothing. Fixed with the op, at deleteProofAwaitFSMOpsVersion.
func (r DestroyedConfirmResult) unchangedForActionLog() bool { return r.Confirmed == 0 }

// DeleteProofsPage is one page of the records that wait for a node, in
// (sandbox, incarnation) order. More says a next page starts after the
// last row.
type DeleteProofsPage struct {
	Rows []DestroyedRow `json:"rows"`
	More bool           `json:"more,omitempty"`
}

func (d *DestroyedConfirm) validate() error {
	if d == nil || strings.TrimSpace(d.NodeID) == "" {
		return ErrDestroyedConfirmInvalid
	}
	if len(d.Rows) == 0 || len(d.Rows) > MaxDestroyedConfirmRows {
		return fmt.Errorf("%w: %d rows, want 1 to %d", ErrDestroyedConfirmInvalid, len(d.Rows), MaxDestroyedConfirmRows)
	}
	for _, row := range d.Rows {
		if strings.TrimSpace(row.SandboxID) == "" || strings.TrimSpace(row.IncarnationID) == "" {
			return fmt.Errorf("%w: row %+v", ErrDestroyedConfirmInvalid, row)
		}
	}
	return nil
}

// deleteAwaitNodesLocked is the nodes a delete's record waits for: every
// node that may still hold a copy of existing. That is its owner, the
// owner it was orphaned from, and its owner history (a failover keeps the
// incarnation, so a node that was cut off before a move holds a copy of
// the same lifetime). Left out: the node that proposed the delete, which
// destroyed its own copy before it did; nodes the cell has deleted, which
// never come back; and every node for a reservation, whose create's own
// rollback ends it. Nil unless the leader set the flag and the cell's
// active version is the feature's.
func (f *placementFSM) deleteAwaitNodesLocked(cmd command, existing Placement) []string {
	if !cmd.AwaitOwnerConfirm || f.activeFVValue() < deleteProofAwaitFSMOpsVersion ||
		existing.IsReserved() || existing.ReservedWhenFenced {
		return nil
	}
	proposer := proposerNodeID(cmd.Proposer)
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || id == proposer || slices.Contains(out, id) {
			return
		}
		if _, denied := f.deniedNodes[id]; denied {
			return
		}
		out = append(out, id)
	}
	add(existing.OwnerNodeID)
	add(existing.OrphanedOwnerNodeID)
	for _, id := range existing.AuditNodeIDs {
		add(id)
	}
	return out
}

// proposerNodeID is the node id in a Proposer, "" for none.
func proposerNodeID(p string) string {
	for _, form := range []func(string) string{NodeProposer, ServerProposer} {
		if id, ok := strings.CutPrefix(p, form("")); ok {
			return id
		}
	}
	return ""
}

// awaitAuditACLLocked indexes a record that waits for its nodes, in place
// of the two orderings: the cap and the prune never see it.
func (f *placementFSM) awaitAuditACLLocked(acl AuditACL) {
	if f.auditACLAwaitByNode == nil {
		f.auditACLAwaitByNode = make(map[string]*btree.BTreeG[DestroyedRow])
	}
	row := awaitRowOf(acl)
	for _, node := range acl.AwaitNodes {
		set := f.auditACLAwaitByNode[node]
		if set == nil {
			set = btree.NewG[DestroyedRow](32, destroyedRowLess)
			f.auditACLAwaitByNode[node] = set
		}
		set.ReplaceOrInsert(row)
	}
	f.auditACLAwaiting++
}

// awaitRowOf is a record's row in the node index. Its auditACLKey is the
// record's key in auditACLs, as for a confirm's rows.
func awaitRowOf(acl AuditACL) DestroyedRow {
	return DestroyedRow{SandboxID: strings.TrimSpace(acl.SandboxID), IncarnationID: strings.TrimSpace(acl.IncarnationID)}
}

func destroyedRowLess(a, b DestroyedRow) bool { return compareDestroyedRows(a, b) < 0 }

// unindexAuditACLLocked drops a record from the index it is in: the node
// index while it waits, else the two orderings.
func (f *placementFSM) unindexAuditACLLocked(key string, acl AuditACL) {
	if len(acl.AwaitNodes) > 0 {
		for _, node := range acl.AwaitNodes {
			f.dropAwaitRowLocked(node, awaitRowOf(acl))
		}
		f.auditACLAwaiting--
		return
	}
	if f.auditACLByVersion != nil {
		f.auditACLByVersion.Delete(auditACLOrderOf(key, acl))
		f.auditACLByExpiry.Delete(auditACLOrderOf(key, acl))
	}
}

// mergeAwaitNodes is a's nodes, then b's not in a.
func mergeAwaitNodes(a, b []string) []string {
	out := slices.Clone(a)
	for _, n := range b {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

func (f *placementFSM) dropAwaitRowLocked(node string, row DestroyedRow) {
	if set := f.auditACLAwaitByNode[node]; set != nil {
		set.Delete(row)
		if set.Len() == 0 {
			delete(f.auditACLAwaitByNode, node)
		}
	}
}

// releaseAwaitNodeLocked takes node off key's record. The last node out
// makes it an ordinary record, back in the cap's and the prune's
// orderings with its first expiry; one with no expiry
// (SB_AUDIT_DELETED_GRACE=0 keeps no records) goes at once. It does not
// evict over the cap: the next retained record does, oldest first, so
// every replica evicts the same ones. Reports whether node was on the
// record.
func (f *placementFSM) releaseAwaitNodeLocked(key, node string) bool {
	acl, ok := f.auditACLs[key]
	if !ok || !slices.Contains(acl.AwaitNodes, node) {
		return false
	}
	f.dropAwaitRowLocked(node, awaitRowOf(acl))
	acl.AwaitNodes = slices.DeleteFunc(slices.Clone(acl.AwaitNodes), func(n string) bool { return n == node })
	if len(acl.AwaitNodes) > 0 {
		f.auditACLs[key] = acl
		return true
	}
	acl.AwaitNodes = nil
	f.auditACLAwaiting--
	f.auditACLs[key] = acl
	if acl.ExpiresUnix <= 0 {
		f.removeAuditACLLocked(key)
		return true
	}
	ord := auditACLOrderOf(key, acl)
	f.auditACLByVersion.ReplaceOrInsert(ord)
	f.auditACLByExpiry.ReplaceOrInsert(ord)
	return true
}

// denyReleaseBatch bounds how many records one apply takes a deleted node
// off. All of a node's 100,000 records in the deny's own apply held the
// FSM lock for about 100 ms; the leader confirms the rest in the node's
// name, a page per write (ReleaseDeniedDeleteProofs).
var denyReleaseBatch = 1000 // a var only so tests can lower it

// releaseAwaitsOfNodeLocked takes a deleted node off its first records, in
// row order, at most denyReleaseBatch: it never comes back to confirm.
// opDenyNode calls it.
func (f *placementFSM) releaseAwaitsOfNodeLocked(node string) {
	set := f.auditACLAwaitByNode[node]
	if set == nil {
		return
	}
	f.ensureAuditACLIndexesLocked()
	rows := make([]DestroyedRow, 0, min(set.Len(), denyReleaseBatch))
	set.Ascend(func(r DestroyedRow) bool {
		rows = append(rows, r)
		return len(rows) < denyReleaseBatch
	})
	for _, r := range rows {
		f.releaseAwaitNodeLocked(auditACLKey(r.SandboxID, r.IncarnationID), node)
	}
}

// applyConfirmDestroyedLocked takes the node off each named record. A
// record that is gone, or that does not wait for this node, is skipped,
// so a retry changes nothing. Below the gate it changes nothing at all:
// an older server does not know the op.
func (f *placementFSM) applyConfirmDestroyedLocked(cmd command) any {
	d := cmd.DestroyedConfirm
	if err := d.validate(); err != nil {
		return err
	}
	var out DestroyedConfirmResult
	if f.activeFVValue() < deleteProofAwaitFSMOpsVersion {
		out.Skipped = len(d.Rows)
		return out
	}
	f.ensureAuditACLIndexesLocked()
	node := strings.TrimSpace(d.NodeID)
	if d.ForDenied {
		if _, denied := f.deniedNodes[node]; !denied {
			return fmt.Errorf("%w: %s", ErrDestroyedConfirmNotDenied, node)
		}
	}
	for _, row := range d.Rows {
		if f.releaseAwaitNodeLocked(auditACLKey(row.SandboxID, row.IncarnationID), node) {
			out.Confirmed++
		} else {
			out.Skipped++
		}
	}
	return out
}

// deleteProofsAwaiting is one page of the records that wait for node,
// after the row after (none for the first page).
func (f *placementFSM) deleteProofsAwaiting(node string, after DestroyedRow, limit int) DeleteProofsPage {
	if limit <= 0 || limit > MaxDestroyedConfirmRows {
		limit = MaxDestroyedConfirmRows
	}
	f.mu.RLock()
	rows := []DestroyedRow{}
	if set := f.auditACLAwaitByNode[strings.TrimSpace(node)]; set != nil {
		rows = make([]DestroyedRow, 0, min(set.Len(), limit+1))
		set.AscendGreaterOrEqual(after, func(r DestroyedRow) bool {
			if compareDestroyedRows(r, after) > 0 {
				rows = append(rows, r)
			}
			return len(rows) <= limit
		})
	}
	f.mu.RUnlock()
	page := DeleteProofsPage{Rows: rows}
	if len(rows) > limit {
		page.Rows, page.More = rows[:limit], true
	}
	return page
}

func compareDestroyedRows(a, b DestroyedRow) int {
	if c := strings.Compare(a.SandboxID, b.SandboxID); c != 0 {
		return c
	}
	return strings.Compare(a.IncarnationID, b.IncarnationID)
}

// deleteProofsAwaitingCount is how many records wait for a node.
func (f *placementFSM) deleteProofsAwaitingCount() int {
	if f == nil {
		return 0
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.auditACLAwaiting
}

// The gauges read the server's FSM at scrape time: rolloutMetricsSource is
// the FSM of the server in this process, nil on a worker or gateway, which
// reports 0. Every server reports the same, and a new leader needs no
// warm-up.
func init() {
	expvar.Publish("aerolvm_cluster_delete_proofs_awaiting", expvar.Func(func() any {
		return rolloutMetricsSource.Load().deleteProofsAwaitingCount()
	}))
	expvar.Publish("aerolvm_cluster_delete_proofs_awaiting_cap", expvar.Func(func() any { return deleteProofAwaitCap.Load() }))
}

// awaitsDeleteConfirmStamp is the flag this leader writes on a delete:
// it serves remote nodes, and every server applies the flag the same way.
// The gate is the active version alone, an atomic read, as for the
// proposer (proposerFor).
func (c *Cluster) awaitsDeleteConfirmStamp() bool {
	return c != nil && c.fsm != nil && strings.TrimSpace(c.cfg.ClusterLinkListenAddr) != "" &&
		c.fsm.activeFVValue() >= deleteProofAwaitFSMOpsVersion
}

// awaitStamp is the flag and the cap this leader writes on a delete: the
// cap only with the flag, so an entry without it reads the same as before.
func (c *Cluster) awaitStamp(del bool) (bool, int64) {
	if !del || !c.awaitsDeleteConfirmStamp() {
		return false, 0
	}
	return true, c.awaitMax()
}

// awaitMax is this server's SB_AUDIT_DELETED_AWAIT_MAX; 0 is the default,
// as SB_AUDIT_DELETED_INDEX_MAX's 0 is. The leader stamps it, so it is
// bounded here too, not only by the config check: no entry carries more
// than config.MaxAuditDeletedAwaitMax.
func (c *Cluster) awaitMax() int64 {
	if c.cfg.AuditDeletedAwaitMax > 0 {
		return int64(min(c.cfg.AuditDeletedAwaitMax, config.MaxAuditDeletedAwaitMax))
	}
	return config.DefaultAuditDeletedAwaitMax
}

// admitDestroyedConfirm refuses the confirm on the leader until the cell's
// active version is the feature's: the apply would skip it anyway, and a
// refusal tells the node to send it again later.
func (c *Cluster) admitDestroyedConfirm(cmd command) error {
	if cmd.Op != opConfirmDestroyed || c.fsm.activeFVValue() >= deleteProofAwaitFSMOpsVersion {
		return nil
	}
	return fmt.Errorf("%w: the cell's active version is below %d, which the destroyed confirm needs", ErrClusterVersion, deleteProofAwaitFSMOpsVersion)
}

// DeleteProofConfirmer is a client whose node tells the cell which deleted
// lifetimes it holds no copy of (the service's Reconcile pass).
type DeleteProofConfirmer interface {
	// AwaitsDeleteConfirms reports whether the pass should ask at all.
	AwaitsDeleteConfirms() bool
	// DeleteProofsAwaiting is one page of the records that wait for this
	// node, after the row after.
	DeleteProofsAwaiting(ctx context.Context, after DestroyedRow, limit int) (DeleteProofsPage, error)
	// ConfirmDestroyed says this node holds no copy of rows.
	ConfirmDestroyed(ctx context.Context, rows []DestroyedRow) error
}

// DeleteProofsSource serves the read to a node (the internal route).
type DeleteProofsSource interface {
	DeleteProofsAwaitingFor(node string, after DestroyedRow, limit int) DeleteProofsPage
}

// AwaitsDeleteConfirms reports whether a record waits for this server. A
// server reads its own copy, so it asks only when there is one.
func (c *Cluster) AwaitsDeleteConfirms() bool {
	if c == nil || c.fsm == nil {
		return false
	}
	c.fsm.mu.RLock()
	defer c.fsm.mu.RUnlock()
	return c.fsm.auditACLAwaitByNode[c.nodeID] != nil
}

// DeleteProofsAwaiting reads this server's own copy.
func (c *Cluster) DeleteProofsAwaiting(_ context.Context, after DestroyedRow, limit int) (DeleteProofsPage, error) {
	return c.DeleteProofsAwaitingFor(c.nodeID, after, limit), nil
}

// DeleteProofsAwaitingFor is the route's read, from this server's copy. A
// follower behind the leader may list a record a confirm already ended,
// which the next confirm skips, or miss a new one, which the next pass
// finds.
func (c *Cluster) DeleteProofsAwaitingFor(node string, after DestroyedRow, limit int) DeleteProofsPage {
	if c == nil || c.fsm == nil {
		return DeleteProofsPage{}
	}
	return c.fsm.deleteProofsAwaiting(node, after, limit)
}

// ConfirmDestroyed proposes this server's confirm.
func (c *Cluster) ConfirmDestroyed(ctx context.Context, rows []DestroyedRow) error {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return fmt.Errorf("cluster: node holds no placement state")
	}
	return c.applyCommand(ctx, destroyedConfirmCommand(c.nodeID, rows))
}

// deniedReleaseMaxPages bounds one ReleaseDeniedDeleteProofs call, over
// all deleted nodes: 200 pages of deniedReleasePageRows is 100,000
// records, the default cap, so one maintenance tick drains a node at the
// default cap; a larger backlog goes on at the next tick. Both are vars
// only so tests can lower them.
var (
	deniedReleaseMaxPages = 200
	deniedReleasePageRows = MaxDestroyedConfirmRows
	// releaseDeniedBeforeWrite, set only by tests, runs between the
	// leader's read of a page and its write: where a fresh join can
	// replace the deny, and only the apply's check stops the release.
	releaseDeniedBeforeWrite func(node string)
)

// DeniedDeleteProofReleaser is a server whose leader ends the waits of
// deleted nodes (the service's maintenance tick).
type DeniedDeleteProofReleaser interface {
	ReleaseDeniedDeleteProofs(ctx context.Context) (int, error)
}

// ReleaseDeniedDeleteProofs takes each deleted node off the records that
// still wait for it, a page per Raft write, until none wait or the call has
// written deniedReleaseMaxPages pages; it reports how many rows it took the
// nodes off. The deny's own apply takes only the first denyReleaseBatch,
// so its lock stays short. The leader releases in the node's name, marked
// ForDenied: a deleted node never comes back to confirm. Only the leader
// sends it, as for the prune: one writer, not one per server. It keeps no
// state of its own: what is left is in the FSM, so after a leader change
// the next leader's tick goes on from there. It counts the rows the apply
// took the node off, read back from the FSM around the write, not the rows
// it sent: applyCommand does not return the apply's answer, and a row
// another write took off first is not this call's. A page that takes no record
// (below the gate, or an index row the apply would not change) moves to
// the next node, so it cannot loop; so does a node that is no longer
// denied when the entry applies (a fresh join replaced the deny).
func (c *Cluster) ReleaseDeniedDeleteProofs(ctx context.Context) (int, error) {
	if c == nil || c.fsm == nil || c.raft == nil || c.raft.raft == nil || c.raft.raft.State() != raft.Leader {
		return 0, nil
	}
	released, pages := 0, 0
	for _, node := range c.fsm.deniedNodesAwaited() {
		for pages < deniedReleaseMaxPages {
			page := c.fsm.deleteProofsAwaiting(node, DestroyedRow{}, deniedReleasePageRows)
			if len(page.Rows) == 0 {
				break
			}
			pages++
			cmd := destroyedConfirmCommand(node, page.Rows)
			cmd.DestroyedConfirm.ForDenied = true
			if releaseDeniedBeforeWrite != nil {
				releaseDeniedBeforeWrite(node)
			}
			before := c.fsm.awaitingAmong(node, page.Rows)
			err := c.applyCommand(ctx, cmd)
			if errors.Is(err, ErrDestroyedConfirmNotDenied) {
				break
			}
			if err != nil {
				return released, err
			}
			if next := c.fsm.deleteProofsAwaiting(node, DestroyedRow{}, 1); len(next.Rows) > 0 && next.Rows[0] == page.Rows[0] {
				break
			}
			released += before - c.fsm.awaitingAmong(node, page.Rows)
		}
	}
	return released, nil
}

// awaitingAmong counts the rows whose record still waits for node.
func (f *placementFSM) awaitingAmong(node string, rows []DestroyedRow) int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	n := 0
	for _, r := range rows {
		if acl, ok := f.auditACLs[auditACLKey(r.SandboxID, r.IncarnationID)]; ok && slices.Contains(acl.AwaitNodes, node) {
			n++
		}
	}
	return n
}

// deniedNodesAwaited are the deleted nodes some record still waits for, in
// order.
func (f *placementFSM) deniedNodesAwaited() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []string
	for node := range f.auditACLAwaitByNode {
		if _, denied := f.deniedNodes[node]; denied {
			out = append(out, node)
		}
	}
	slices.Sort(out)
	return out
}

func destroyedConfirmCommand(nodeID string, rows []DestroyedRow) command {
	return command{Op: opConfirmDestroyed, DestroyedConfirm: &DestroyedConfirm{NodeID: nodeID, Rows: rows}}
}

// AwaitsDeleteConfirms reports whether this node is in remote mode, may
// own sandboxes, and every live control-plane member runs a build that
// serves the read. Only a remote cell's leader makes records wait, so a
// flat cluster's node never asks, and only an owner is waited for, so a
// gateway never asks either.
func (a *Agent) AwaitsDeleteConfirms() bool {
	return a != nil && a.OrchestratorRemote() && CanOwnSandboxRole(a.cfg.NodeRole) && a.deleteProofReadServed()
}

// deleteProofReadServed is AwaitsDeleteConfirms' version gate alone: every
// orchestrator node runs a build that serves the read and applies the
// confirm. A remote worker's gossip holds no server, so it reads the
// link's servers (controlPlaneAtLeast).
func (a *Agent) deleteProofReadServed() bool {
	return a.controlPlaneAtLeast(deleteProofAwaitFSMOpsVersion)
}

// DeleteProofsAwaiting asks a server for the records that wait for this
// node. The server answers for the caller's certificate, so the node
// names no one.
func (a *Agent) DeleteProofsAwaiting(ctx context.Context, after DestroyedRow, limit int) (DeleteProofsPage, error) {
	if a == nil {
		return DeleteProofsPage{}, fmt.Errorf("cluster: agent is not configured")
	}
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	if after.SandboxID != "" {
		q.Set("after_sandbox_id", after.SandboxID)
		q.Set("after_incarnation_id", after.IncarnationID)
	}
	path := PublicInternalDeleteProofsPath + "?" + q.Encode()
	var out DeleteProofsPage
	if err := a.doControlPlaneJSON(ctx, http.MethodGet, path, path, nil, &out); err != nil {
		return DeleteProofsPage{}, err
	}
	return out, nil
}

// ConfirmDestroyed proposes this node's confirm; the leader takes it only
// in this node's own name (peerMayPropose).
func (a *Agent) ConfirmDestroyed(ctx context.Context, rows []DestroyedRow) error {
	if a == nil {
		return fmt.Errorf("cluster: agent is not configured")
	}
	return a.applyCommand(ctx, destroyedConfirmCommand(a.nodeID, rows))
}
