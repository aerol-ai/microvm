package service

import (
	"context"
	"errors"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/internal/store"
)

// The token mirror's reset after a cell generation change, wired on a
// worker or gateway (plans/cell-generation-id.md, sections 2.4 and 10). The
// mirror (internal/identity) does the reset and the carry; the cluster
// client confirms the id and stores the carry base; this file joins them:
//   - the mirror's carry lives in state.db (tokenCarryStore);
//   - the cluster client reads the mirror's copy for the base;
//   - each confirm event that is a reset starts the mirror's reset, with the
//     window for this node's role.

// gatewayTokenResetWindow is a gateway's spread before its token walk. A
// gateway serves every API call that comes in through the cell's front
// door, so it walks within seconds; the walks of a few gateways are small
// next to the workers', which take the leader's spread (section 9).
const gatewayTokenResetWindow = 3 * time.Second

// tokenResetWindow is the spread before the token walk after a reset: a
// gateway's few seconds, or the leader's spread for a worker, never under
// the 30 s floor (a leader of an older build sends none). A node that is
// both a gateway and a worker takes the worker's: the leader counted it
// as a walker.
func tokenResetWindow(cfg config.Config, spread time.Duration) time.Duration {
	if cfg.IsIngress() && !cfg.IsWorker() {
		return gatewayTokenResetWindow
	}
	return max(spread, cluster.TokenWalkSpreadFloor)
}

// tokenCarryStore is the mirror's identity.CarryStore over state.db (store
// migration 23).
type tokenCarryStore struct {
	db  *store.Store
	now func() time.Time
}

func (c tokenCarryStore) CarryBase(ctx context.Context, generationID string) (identity.CarryBase, bool, error) {
	b, ok, err := c.db.CellGenerationCarryBase(ctx, generationID)
	return identity.CarryBase{GenerationID: b.GenerationID, Cursor: b.Cursor, Cut: b.Cut, TokenIDs: b.TokenIDs}, ok, err
}

func (c tokenCarryStore) CommitCarry(ctx context.Context, generationID string, ids []string, held func(string) bool) (int, error) {
	n, err := c.db.CommitCellGenerationCarry(ctx, generationID, ids, held, c.now())
	if errors.Is(err, store.ErrCarryBaseGone) {
		return 0, identity.ErrCarryBaseGone
	}
	return n, err
}

func (c tokenCarryStore) DropCarryBase(ctx context.Context, generationID string) error {
	return c.db.DropCellGenerationCarryBase(ctx, generationID)
}

func (c tokenCarryStore) Carried(ctx context.Context) ([]string, error) {
	return c.db.CellGenerationCarry(ctx)
}

func (c tokenCarryStore) ReleaseCarry(ctx context.Context, ids []string, all bool) error {
	return c.db.ReleaseCellGenerationCarry(ctx, ids, all)
}

// tokenCellGeneration is the cell generation id this node confirmed, for
// the mirror's uncarry (identity/token_uncarry.go); nil for a cluster
// client without one, which applies no uncarry.
func tokenCellGeneration(c any) func() string {
	g, ok := c.(interface{ CellGeneration() string })
	if !ok {
		return nil
	}
	return g.CellGeneration
}

// cellGenerationTokenHooks is the cluster client of a worker or gateway
// (cluster.Agent): the confirm events, and the hook for the carry base.
type cellGenerationTokenHooks interface {
	SubscribeCellGeneration() (<-chan cluster.CellGenerationEvent, func())
	SetCellGenerationTokenCopy(func() (cluster.CellGenerationTokenCopy, bool))
}

// followCellGenerationForTokens joins the mirror to the cluster client. It
// subscribes before the mirror runs: an event before that would find an
// empty copy, whose first walk loads the restored list anyway. It returns
// at once; the follower ends with ctx.
func (s *Service) followCellGenerationForTokens(ctx context.Context, m *identity.TokenMirror) {
	hooks, ok := s.Cluster().(cellGenerationTokenHooks)
	if !ok {
		return
	}
	hooks.SetCellGenerationTokenCopy(func() (cluster.CellGenerationTokenCopy, bool) {
		cp, ok := m.CellGenerationCopy()
		return cluster.CellGenerationTokenCopy{Cursor: cp.Cursor, TokenIDs: cp.TokenIDs, Generation: cp.Generation}, ok
	})
	events, unsubscribe := hooks.SubscribeCellGeneration()
	go func() {
		defer unsubscribe()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, open := <-events:
				if !open {
					return
				}
				// An overflow dropped events, one of which may have been a
				// reset: reset to be safe (the base in state.db keeps
				// the carry right whatever the events said).
				if !ev.Reset && !ev.Overflow {
					continue
				}
				cluster.NoteCellGenerationTokenReset()
				m.ResetForCellGeneration(tokenResetWindow(s.cfg, ev.Spread))
			}
		}
	}()
}
