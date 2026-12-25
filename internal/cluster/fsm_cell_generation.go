package cluster

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
)

// The cell generation id (BYOC Phase 3 item 7; plans/managed-sandbox-plane.md
// ER20).
//
// A restore from a backup, or recover-quorum, puts back a Raft history that
// ends before the one gateways and workers have read. Their cursors are then
// ahead of the cell, every "since" poll answers "unchanged" until the cell
// passes the old cursor, and they keep the token list, deny set and placement
// rows of a history that no longer exists. Nothing in a Raft index says the
// history went back, so the cell names each history instead: a random id in
// the FSM, set at the first election (bootstrap) and again by the server that
// puts a history back. Every answer to a node carries it, and a node that
// sees another id knows its copy is from a history the cell no longer has.
//
// The ids form a tree, not a chain: a restore names the id in effect at its
// cut as its parent (From), and two restores from one backup are siblings.
// cellGenerationVerdict walks that tree.

const (
	// opSetCellGeneration writes a new generation id. Only this server's
	// own generation loop proposes it (cell_generation.go); a raw forward
	// is refused (client.go), so no worker or gateway can force every node
	// into a reset. 65 is a placeholder: 59 to 64 are taken by PRs in
	// flight, so the number is checked again when this merges.
	opSetCellGeneration opCode = 65

	// cellGenerationFSMOpsVersion is the build that applies
	// opSetCellGeneration and snapshots the generation. Nothing proposes
	// the op until every Raft server reports it. A placeholder like the
	// opcode: the next free version on main, so the gate tests pass with
	// no gap. The final number is set when this lands.
	cellGenerationFSMOpsVersion = 34

	// maxCellGenerationHistory bounds the records kept, current included.
	// A node whose id has left them gets an "unknown" cut (and, with the
	// root cut, still a safe one).
	maxCellGenerationHistory = 8
)

// CellGenerationReason says why a generation id was written.
type CellGenerationReason string

const (
	// CellGenerationBootstrap is the cell's first id. Its history goes on
	// unbroken, so it cuts nothing.
	CellGenerationBootstrap CellGenerationReason = "bootstrap"
	// CellGenerationRestore follows a restore that left this server the
	// only voter.
	CellGenerationRestore CellGenerationReason = "restore"
	// CellGenerationRecoverQuorum follows recover-quorum with one voter.
	CellGenerationRecoverQuorum CellGenerationReason = "recover-quorum"
)

func (r CellGenerationReason) valid() bool {
	switch r {
	case CellGenerationBootstrap, CellGenerationRestore, CellGenerationRecoverQuorum:
		return true
	}
	return false
}

// CellGeneration is one generation record.
type CellGeneration struct {
	// ID is 128 random bits, hex. The proposer picks it, never Apply.
	ID string `json:"id"`
	// From is the id this one replaced: the id in effect at CutIndex for a
	// restore, the previous current id for a first id ("" then).
	From string `json:"from,omitempty"`
	// CutIndex is the last Raft index of the history that was put back:
	// every entry at or below it is from the old history, every entry of
	// the new one is above it. 0 for a first id, which cuts nothing.
	CutIndex uint64 `json:"cut_index,omitempty"`
	// Nonce comes from the marker that asked for this id, so a server that
	// crashed after the op committed sees it already done.
	Nonce  string               `json:"nonce,omitempty"`
	Reason CellGenerationReason `json:"reason"`
	// Index is the op's own Raft index, set by Apply.
	Index uint64 `json:"index"`
}

// cuts reports whether this record cuts its parent's history.
func (g CellGeneration) cuts() bool { return g.Reason != CellGenerationBootstrap }

// CellGenerationChange is opSetCellGeneration's payload.
type CellGenerationChange struct {
	ID       string               `json:"id"`
	From     string               `json:"from,omitempty"`
	CutIndex uint64               `json:"cut_index,omitempty"`
	Nonce    string               `json:"nonce,omitempty"`
	Reason   CellGenerationReason `json:"reason"`
}

// CellGenerationState is the FSM's generation state, snapshotted.
type CellGenerationState struct {
	// History holds the last maxCellGenerationHistory records, oldest
	// first; the last one is the current id.
	History []CellGeneration
}

// cellGenerationApplyResult is opSetCellGeneration's FSM answer. Changed is
// false when the compare-and-set on From did not match: another change won.
type cellGenerationApplyResult struct {
	Changed bool
	Current CellGeneration
}

var (
	// ErrCellGenerationInvalid is an op whose payload no proposer of this
	// build writes.
	ErrCellGenerationInvalid = errors.New("cluster: invalid cell generation change")
	// errCellGenerationOpNotForwardable refuses the op on the raw forward
	// route: only a server's own generation loop proposes it.
	errCellGenerationOpNotForwardable = errors.New("cluster: the cell generation is written only by a server's own generation loop")
)

// cellGenerationReplicated reports whether every Raft server applies
// opSetCellGeneration, so a proposal cannot stop an older server's apply.
func (c *Cluster) cellGenerationReplicated() bool {
	if c == nil || c.raft == nil || c.raft.raft == nil {
		return false
	}
	return c.raftServersSupport(cellGenerationFSMOpsVersion, "the cell generation id") == nil
}

// proposeCellGeneration writes ch on this server's Raft, as leader. It is the
// only proposer of the op; the forward route refuses it.
func (c *Cluster) proposeCellGeneration(ctx context.Context, ch CellGenerationChange) (cellGenerationApplyResult, error) {
	if !c.IsLeader() {
		return cellGenerationApplyResult{}, ErrNotLeader
	}
	payload, err := encodeCommand(command{Op: opSetCellGeneration, CellGeneration: &ch})
	if err != nil {
		return cellGenerationApplyResult{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	res, err := c.applyEncodedLocalResult(ctx, payload)
	if err != nil {
		return cellGenerationApplyResult{}, err
	}
	out, ok := res.(cellGenerationApplyResult)
	if !ok {
		return cellGenerationApplyResult{}, fmt.Errorf("cluster: cell generation apply returned %T", res)
	}
	return out, nil
}

// newCellGenerationID returns a fresh random id. crypto/rand.Read cannot
// fail (since Go 1.24 it ends the program rather than return an error), so
// there is no error to hand back.
func newCellGenerationID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// validCellGenerationID reports whether id has the shape newCellGenerationID
// gives: 32 lowercase hex characters.
func validCellGenerationID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// applySetCellGenerationLocked is a compare-and-set on From: the change
// lands only while the current id is From, so the first-id loop and a
// restore's marker, or a marker retried after its op committed, give one
// change, never two. It reads only the command and the FSM, so every
// server and every replay reaches the same state.
func (f *placementFSM) applySetCellGenerationLocked(cmd command, index uint64) any {
	ch := cmd.CellGeneration
	if ch == nil || !validCellGenerationID(ch.ID) || ch.ID == ch.From || !ch.Reason.valid() ||
		(ch.From != "" && !validCellGenerationID(ch.From)) {
		return ErrCellGenerationInvalid
	}
	if ch.Reason == CellGenerationBootstrap && (ch.From != "" || ch.CutIndex != 0) {
		return ErrCellGenerationInvalid
	}
	cur, _ := f.cellGenerationCurrentLocked()
	if cur.ID != ch.From {
		return cellGenerationApplyResult{Current: cur}
	}
	// A history never returns to an id it had: ids are random, so one seen
	// again is a replayed or forged change.
	for _, g := range f.cellGen.History {
		if g.ID == ch.ID {
			return cellGenerationApplyResult{Current: cur}
		}
	}
	rec := CellGeneration{ID: ch.ID, From: ch.From, CutIndex: ch.CutIndex, Nonce: ch.Nonce, Reason: ch.Reason, Index: index}
	f.cellGen.History = append(f.cellGen.History, rec)
	if n := len(f.cellGen.History); n > maxCellGenerationHistory {
		f.cellGen.History = slices.Clone(f.cellGen.History[n-maxCellGenerationHistory:])
	}
	return cellGenerationApplyResult{Changed: true, Current: rec}
}

// cellGenerationCurrentLocked is the current record; false while the cell
// has no id.
func (f *placementFSM) cellGenerationCurrentLocked() (CellGeneration, bool) {
	if n := len(f.cellGen.History); n > 0 {
		return f.cellGen.History[n-1], true
	}
	return CellGeneration{}, false
}

// cellGenerationCurrent is the current record under the read lock.
func (f *placementFSM) cellGenerationCurrent() (CellGeneration, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cellGenerationCurrentLocked()
}

// cellGenerationHistory is a copy of the records, oldest first.
func (f *placementFSM) cellGenerationHistory() []CellGeneration {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.Clone(f.cellGen.History)
}

// cellGenerationSnapshotLocked is the state for a snapshot: nil while the
// cell has no id, so a cluster that never wrote one writes the snapshot it
// wrote before.
func (f *placementFSM) cellGenerationSnapshotLocked() *CellGenerationState {
	if len(f.cellGen.History) == 0 {
		return nil
	}
	return &CellGenerationState{History: slices.Clone(f.cellGen.History)}
}

// restoreCellGenerationLocked swaps the generation in with the rows it came
// with: a snapshot install moves both under the same f.mu hold.
func (f *placementFSM) restoreCellGenerationLocked(st *CellGenerationState) {
	f.cellGen = CellGenerationState{}
	if st != nil {
		f.cellGen.History = slices.Clone(st.History)
	}
}

// generationVerdictKind is what the leader tells a node whose id differs.
type generationVerdictKind int

const (
	// verdictMatch: the node holds the current id.
	verdictMatch generationVerdictKind = iota
	// verdictAdopt: only the first id lies between the node's copy and the
	// current id (a node with no id, against a cell that never went back).
	// The node takes the id and changes nothing else.
	verdictAdopt
	// verdictReset: a restore lies between them. The node holds its
	// sandboxes, reloads, and carries over what it saw revoked up to Cut.
	verdictReset
)

// generationCut is a Raft index that may be unknown. For a root cut, None
// means the walk to the root crosses no cut.
type generationCut struct {
	Index uint64
	Known bool
	None  bool
}

// headerValue is the cut as the wire spells it.
func (c generationCut) headerValue() string {
	switch {
	case !c.Known:
		return "unknown"
	case c.None:
		return "none"
	}
	return fmt.Sprint(c.Index)
}

// generationVerdict is the leader's answer for one seen id.
type generationVerdict struct {
	Kind generationVerdictKind
	// Cut is the smallest cut on the tree path between the seen id and the
	// current one (reset only).
	Cut generationCut
	// RootCut is the smallest cut on the current id's walk to the root.
	RootCut generationCut
	Current CellGeneration
}

// cellGenerationVerdict walks the tree of ids in history from the node's
// seen id (none: the node holds no id) to the current id, the last record.
//
// Seen S and current X: walk From links up from X to the root, marking each
// record; walk up from S until a marked record (the lowest common ancestor)
// or the root. S's history kept the ancestor's up to the smallest cut on
// S's side, X's up to the smallest on its side, so they share only what
// both kept: the cut is the smallest CutIndex below the ancestor on both
// walks. A first id cuts nothing. A record a walk needs that has left
// history gives an unknown cut. history must not be empty.
func cellGenerationVerdict(history []CellGeneration, seen string, none bool) generationVerdict {
	cur := history[len(history)-1]
	v := generationVerdict{Current: cur}
	byID := make(map[string]CellGeneration, len(history))
	for _, g := range history {
		byID[g.ID] = g
	}
	// X's walk to the root. The step limit guards a history that a bug
	// left with a loop; a real one has none (each From existed before).
	var xChain []CellGeneration
	marked := make(map[string]int, len(history))
	xReachesRoot := false
	for g, ok, steps := cur, true, 0; ok && steps <= len(history); steps++ {
		marked[g.ID] = len(xChain)
		xChain = append(xChain, g)
		if g.From == "" {
			xReachesRoot = true
			break
		}
		g, ok = byID[g.From]
	}
	if xReachesRoot {
		v.RootCut = minGenerationCut(xChain)
	}
	// A match answers the root cut too: the node stores it with the id,
	// and its fallback (2.4) needs it when that id later leaves history.
	if !none && seen == cur.ID {
		v.Kind = verdictMatch
		return v
	}
	v.Kind = verdictReset
	var sSide, xSide []CellGeneration
	if none {
		if !xReachesRoot {
			return v
		}
		xSide = xChain
	} else {
		s, ok := byID[seen]
		if !ok {
			return v
		}
		found := false
		for steps := 0; steps <= len(history); steps++ {
			if pos, hit := marked[s.ID]; hit {
				xSide, found = xChain[:pos], true
				break
			}
			sSide = append(sSide, s)
			if s.From == "" {
				if !xReachesRoot {
					return v
				}
				xSide, found = xChain, true
				break
			}
			if s, ok = byID[s.From]; !ok {
				return v
			}
		}
		if !found {
			return v
		}
	}
	cut := minGenerationCut(append(slices.Clone(sSide), xSide...))
	if cut.None {
		if none {
			v.Kind = verdictAdopt
			return v
		}
		// Two first ids with nothing between them: not a history this
		// build writes. Reset with an unknown cut, the safe answer.
		return v
	}
	v.Cut = cut
	return v
}

// minGenerationCut is the smallest CutIndex among records that cut, or None.
func minGenerationCut(recs []CellGeneration) generationCut {
	out := generationCut{Known: true, None: true}
	for _, g := range recs {
		if !g.cuts() {
			continue
		}
		if out.None || g.CutIndex < out.Index {
			out = generationCut{Index: g.CutIndex, Known: true}
		}
	}
	return out
}
