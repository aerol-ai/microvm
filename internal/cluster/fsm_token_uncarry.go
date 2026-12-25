package cluster

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/aerol-ai/microvm/internal/identity"
)

// The token uncarry (plans/cell-generation-id.md, section 2.4;
// identity/token_uncarry.go). After a restore every worker and gateway
// carries the tokens it saw revoked after the backup. An admin who wants
// one back uncarries it: this op stores one record per cell generation,
// and the mirrors of that generation drop the named ids (or all) from
// their carry. The record rides the token feed: every change answer past
// its index and every walk's first page.
//
//	admin ─► POST /v1/cluster/tokens/uncarry ─► server ─► leader: gate, id ─► opUncarryAPITokens
//	mirror (worker, gateway) ◄─ changes / first page carry the record ─► release ids of its generation
const (
	// opUncarryAPITokens writes the uncarry record. 71 is a placeholder,
	// the next free opcode after the action log's 70; it is set to the
	// next free one at this PR's merge turn.
	opUncarryAPITokens opCode = 71

	// tokenUncarryFSMOpsVersion is the build that applies
	// opUncarryAPITokens and snapshots the record. A placeholder like the
	// opcode: the next free version on this branch, set when this lands.
	tokenUncarryFSMOpsVersion = 42
)

// ErrTokenUncarryGeneration is an uncarry the leader cannot pin to a cell
// generation: the cell has no id yet, or the id changed between the
// proposal and its apply (the record would release a carry the admin never
// saw).
var ErrTokenUncarryGeneration = errors.New("cluster: the token uncarry names no current cell generation")

// errTokenUncarryOpNotForwardable refuses the op on the raw forward route:
// only the leader's uncarry path proposes it.
var errTokenUncarryOpNotForwardable = errors.New("cluster: the token uncarry is written only through the token write path")

// applyUncarryAPITokensLocked stores the record for the generation it
// names, which must be the current one. A second uncarry of the same
// generation adds its ids to the record (all stays all), so an admin can
// lift tokens one at a time; one of a new generation replaces the record,
// as the carry it lifts is new too. Applying the same command twice
// changes nothing but the index.
func (f *placementFSM) applyUncarryAPITokensLocked(cmd command, index uint64) error {
	in := cmd.TokenUncarry.Clone()
	if in == nil {
		return fmt.Errorf("placementFSM: opUncarryAPITokens requires a record")
	}
	if err := in.Validate(); err != nil {
		return err
	}
	cur, ok := f.cellGenerationCurrentLocked()
	if !ok || cur.ID != in.GenerationID {
		return fmt.Errorf("%w: it names %s", ErrTokenUncarryGeneration, in.GenerationID)
	}
	s := f.apiTokens()
	s.mu.Lock()
	defer s.mu.Unlock()
	if old := s.uncarry; old != nil && old.GenerationID == in.GenerationID {
		in.All = in.All || old.All
		in.IDs = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(old.IDs), in.IDs...))))
		if err := in.Validate(); err != nil {
			return err
		}
		// A retry, or ids already lifted, lifts nothing: no action-log
		// event (#2098 R3-2). The new index below only sends the same
		// record down the feed again.
		f.applyUnchanged = in.All == old.All && slices.Equal(in.IDs, old.IDs)
	}
	in.Index = index
	s.uncarry = in
	s.last = max(s.last, index)
	return nil
}

// uncarrySinceLocked is the record when it was written past since: a
// change answer carries it once per cursor that has not seen it.
func (s *apiTokenState) uncarrySinceLocked(since uint64) *identity.TokenUncarry {
	if s.uncarry == nil || s.uncarry.Index <= since {
		return nil
	}
	return s.uncarry.Clone()
}

// uncarrySnapshot is the record for the FSM snapshot.
func (s *apiTokenState) uncarrySnapshot() *identity.TokenUncarry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.uncarry.Clone()
}

// restoreUncarry replaces the record from a snapshot. An older snapshot
// has none.
func (s *apiTokenState) restoreUncarry(u *identity.TokenUncarry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uncarry = u.Clone()
}

// writeTokenUncarry is the leader's side of an uncarry: it pins the
// record to the current cell generation, checks its shape before the
// proposal (a 400, not a Raft entry), and answers the stored record.
func (c *Cluster) writeTokenUncarry(ctx context.Context, req TokenUncarryRequest) (APITokenWriteResponse, error) {
	cur, ok := c.fsm.cellGenerationCurrent()
	if !ok {
		return APITokenWriteResponse{}, fmt.Errorf("%w: the cell has no generation id yet, so nothing is carried", ErrTokenUncarryGeneration)
	}
	rec := &identity.TokenUncarry{GenerationID: cur.ID, All: req.All, IDs: req.IDs}
	if err := rec.Validate(); err != nil {
		return APITokenWriteResponse{}, err
	}
	payload, err := encodeCommand(command{Op: opUncarryAPITokens, TokenUncarry: rec})
	if err != nil {
		return APITokenWriteResponse{}, fmt.Errorf("cluster: encode command: %w", err)
	}
	if _, err := c.applyEncodedLocalResult(ctx, payload); err != nil {
		return APITokenWriteResponse{}, err
	}
	return APITokenWriteResponse{Uncarry: c.fsm.apiTokens().uncarrySnapshot()}, nil
}
