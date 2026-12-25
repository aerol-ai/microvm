package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/identity"
	"github.com/aerol-ai/microvm/pkg/identitywire"
)

// UncarryAPITokens lifts tokens from the carry of the current cell
// generation (plans/cell-generation-id.md, section 2.4;
// cluster/fsm_token_uncarry.go). After a restore every worker and gateway
// refuses the tokens it saw revoked after the backup, whatever the
// restored list says. An admin who wants one back names it here, or all;
// each node lifts it once it hears of the record (seconds). A token works
// again only if the restored list holds it: this lifts a refusal, it makes
// no token.
//
// Retrying the same call changes nothing: the ids are already in the
// record. A server takes it; a worker or gateway sends it on with the
// caller's credential (forwardTokenWrite). The call is recorded like every
// /v1 write (T5).
func (s *Service) UncarryAPITokens(ctx context.Context, ids []string, all bool) (identity.TokenUncarry, error) {
	if err := s.takesAPITokenWrites(); err != nil {
		return identity.TokenUncarry{}, err
	}
	if !s.ClusterEnabled() {
		return identity.TokenUncarry{}, fmt.Errorf("%w: a single node carries no tokens; the uncarry is for a cluster restored from a backup", ErrAPITokenInvalid)
	}
	clean := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if !identitywire.ValidAPITokenID(id) {
			return identity.TokenUncarry{}, fmt.Errorf("%w: %q is not a token id: an id looks like tok_ followed by 12 letters or digits", ErrAPITokenInvalid, id)
		}
		clean = append(clean, id)
	}
	switch {
	case all && len(clean) > 0:
		return identity.TokenUncarry{}, fmt.Errorf("%w: name token ids or all, not both", ErrAPITokenInvalid)
	case !all && len(clean) == 0:
		return identity.TokenUncarry{}, fmt.Errorf("%w: name at least one token id, or all", ErrAPITokenInvalid)
	case len(clean) > identity.MaxTokenUncarryIDs:
		return identity.TokenUncarry{}, fmt.Errorf("%w: %d ids, more than %d; uncarry all instead", ErrAPITokenInvalid, len(clean), identity.MaxTokenUncarryIDs)
	}
	c, ok := s.Cluster().(apiTokenCluster)
	if !ok {
		return identity.TokenUncarry{}, errNoClusterAPITokens
	}
	resp, err := c.WriteAPIToken(ctx, cluster.APITokenWriteRequest{Uncarry: &cluster.TokenUncarryRequest{IDs: clean, All: all}})
	if err != nil {
		// The id unsettled is a state that passes, not a bad request
		// (review P3-4 on #2117).
		if errors.Is(err, cluster.ErrTokenUncarryGeneration) {
			return identity.TokenUncarry{}, fmt.Errorf("%w: %v", ErrAPITokenUncarryGeneration, err)
		}
		if errors.Is(err, identity.ErrTokenUncarryInvalid) {
			return identity.TokenUncarry{}, fmt.Errorf("%w: %v", ErrAPITokenInvalid, err)
		}
		return identity.TokenUncarry{}, clusterAPITokenError(err)
	}
	if resp.Uncarry == nil {
		// A leader of an older build read the call as something else;
		// the gate should have refused it first.
		return identity.TokenUncarry{}, fmt.Errorf("%w: the leader answered no uncarry record", ErrAPITokensUnavailable)
	}
	if s.logger != nil {
		s.logger.Info("API tokens uncarried", "generation", resp.Uncarry.GenerationID, "ids", len(clean), "all", all,
			"actor", apiTokenCreator(ctx))
	}
	return *resp.Uncarry, nil
}
