package service

import (
	"context"
	"errors"
	"expvar"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/store"
)

// createsPausedEarly counts local-only creates refused before they booted,
// because this node could tell creates are paused
// (aerolvm_cluster_creates_paused_early_total).
var createsPausedEarly = expvar.NewInt("aerolvm_cluster_creates_paused_early_total")

// RefuseLocalOnlyCreateWhilePaused answers cluster.ErrCreatesPaused before a
// create that makes no reservation boots anything, when this node can tell
// with no network call that creates are paused (cluster.CreatesPausedEarly).
// It only spares a boot that the promote would refuse: the binding check
// stays in the leader's apply.
//
// A create of id that would replay a local sandbox is never refused here:
// a keyed retry of a create that landed gets its sandbox, since a replay is
// never promoted again and so the pause never reaches it. So a keyed create
// is refused only when id has no local row, read under id's create lease,
// which the caller holds. When nothing is paused, this is the cluster-client
// read (clusterMu) and one atomic load; the row read happens only while
// paused.
func (s *Service) RefuseLocalOnlyCreateWhilePaused(ctx context.Context, id string) error {
	c := s.Cluster()
	if c == nil || !cluster.CreatesPausedEarly(c) {
		return nil
	}
	if id != "" {
		// A row, or a store that cannot answer: the create decides.
		if _, err := s.store.Get(ctx, id); !errors.Is(err, store.ErrNotFound) {
			return nil
		}
	}
	createsPausedEarly.Add(1)
	return cluster.ErrCreatesPaused
}
