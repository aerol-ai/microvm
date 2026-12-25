package identity

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"slices"
	"strings"
)

// The uncarry (plans/cell-generation-id.md, section 2.4). A node carries
// every token it saw revoked after the backup a restore went back to, and
// refuses it whatever the restored list says. That is right for a token an
// admin revoked; it is wrong for one the admin wants back. The admin then
// uncarries it: one Raft record per cell generation names the ids (or
// all), and every mirror of that generation drops them from its carry. The
// token works again only if the restored list still holds it: an uncarry
// lifts the carry, it never makes a token.

// MaxTokenUncarryIDs bounds one generation's uncarry record. A record rides
// every first page and every change answer past it, so it stays small
// (about 30 KB at the bound); past it, uncarry all.
const MaxTokenUncarryIDs = 1000

// TokenUncarry is the cell's uncarry record for one cell generation. Index
// is the Raft index it was last written at: a mirror applies each index
// once.
type TokenUncarry struct {
	GenerationID string   `json:"generation_id"`
	All          bool     `json:"all,omitempty"`
	IDs          []string `json:"ids,omitempty"`
	Index        uint64   `json:"index"`
}

// ErrTokenUncarryInvalid is an uncarry that names no generation, no ids and
// not all, or more ids than MaxTokenUncarryIDs.
var ErrTokenUncarryInvalid = errors.New("identity: invalid token uncarry")

// Validate checks the record's shape. The ids are tidied in place: trimmed,
// sorted, without repeats.
func (u *TokenUncarry) Validate() error {
	if strings.TrimSpace(u.GenerationID) == "" {
		return fmt.Errorf("%w: no cell generation", ErrTokenUncarryInvalid)
	}
	ids := make([]string, 0, len(u.IDs))
	for _, id := range u.IDs {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	u.IDs = slices.Compact(ids)
	if !u.All && len(u.IDs) == 0 {
		return fmt.Errorf("%w: name token ids or all", ErrTokenUncarryInvalid)
	}
	if len(u.IDs) > MaxTokenUncarryIDs {
		return fmt.Errorf("%w: %d ids, more than %d; uncarry all instead", ErrTokenUncarryInvalid, len(u.IDs), MaxTokenUncarryIDs)
	}
	return nil
}

// Clone copies the record.
func (u *TokenUncarry) Clone() *TokenUncarry {
	if u == nil {
		return nil
	}
	c := *u
	c.IDs = slices.Clone(u.IDs)
	return &c
}

// tokensUncarried counts carried ids this node released on an uncarry.
var tokensUncarried = expvar.NewInt("aerolvm_cluster_generation_uncarried_tokens_total")

// newerUncarry is the later of two records seen in one walk or poll.
func newerUncarry(cur, next *TokenUncarry) *TokenUncarry {
	if next == nil || (cur != nil && cur.Index >= next.Index) {
		return cur
	}
	return next
}

// applyUncarry releases the carried ids an uncarry of this node's cell
// generation names. A record of another generation is not this node's
// carry: a node that has not confirmed it yet, or one confirmed since,
// leaves it. Each index is applied once; a restart applies the current
// record once more, which changes nothing. The store goes first: an id
// released in memory only would come back at the next restart.
func (m *TokenMirror) applyUncarry(ctx context.Context, u *TokenUncarry) error {
	if u == nil || m.cfg.CellGeneration == nil || u.GenerationID != m.cfg.CellGeneration() {
		return nil
	}
	// The index is per generation: after a second restore the new
	// history's indexes can be below an uncarry of the one before (review
	// P2-B on #2117).
	m.mu.RLock()
	done := u.GenerationID == m.uncarryGeneration && u.Index <= m.uncarryIndex
	m.mu.RUnlock()
	if done {
		return nil
	}
	if m.cfg.Carry != nil {
		if err := m.cfg.Carry.ReleaseCarry(ctx, u.IDs, u.All); err != nil {
			return fmt.Errorf("identity: release the uncarried tokens: %w", err)
		}
	}
	m.mu.Lock()
	released := 0
	if u.All {
		released = len(m.carried)
		clear(m.carried)
	} else {
		for _, id := range u.IDs {
			if _, ok := m.carried[id]; ok {
				delete(m.carried, id)
				released++
			}
		}
	}
	if m.uncarryGeneration != u.GenerationID {
		m.uncarryGeneration, m.uncarryIndex = u.GenerationID, 0
	}
	m.uncarryIndex = max(m.uncarryIndex, u.Index)
	m.mu.Unlock()
	tokensUncarried.Add(int64(released))
	if released > 0 {
		m.logInfo("identity: released carried tokens on an uncarry", "generation", u.GenerationID, "released", released, "all", u.All)
	}
	return nil
}
