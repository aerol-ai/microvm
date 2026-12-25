package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/identity"
)

// uncarryCluster is a server's token store for the uncarry: it answers the
// record the leader would, or a forced error.
type uncarryCluster struct {
	*fakeTokenCluster
	reqs []cluster.TokenUncarryRequest
	err  error
	none bool // answer with no record, as an older leader would
}

func (u *uncarryCluster) WriteAPIToken(_ context.Context, req cluster.APITokenWriteRequest) (cluster.APITokenWriteResponse, error) {
	if req.Uncarry == nil {
		return cluster.APITokenWriteResponse{}, errors.New("not an uncarry")
	}
	u.reqs = append(u.reqs, *req.Uncarry)
	if u.err != nil {
		return cluster.APITokenWriteResponse{}, u.err
	}
	if u.none {
		return cluster.APITokenWriteResponse{}, nil
	}
	return cluster.APITokenWriteResponse{Uncarry: &identity.TokenUncarry{GenerationID: "gen-b", All: req.Uncarry.All, IDs: req.Uncarry.IDs, Index: 9}}, nil
}

// TestUncarryAPITokens (plans/cell-generation-id.md, section 2.4): a
// server sends a well-formed uncarry to the cluster and answers the
// record; a malformed one never leaves the node; the cluster's refusals
// keep their meaning; a single node and a worker refuse it.
func TestUncarryAPITokens(t *testing.T) {
	ctx := context.Background()
	single := newTokenService(t, true)
	if _, err := single.UncarryAPITokens(ctx, nil, true); !errors.Is(err, ErrAPITokenInvalid) {
		t.Fatalf("a single node: %v", err)
	}
	worker := newTokenService(t, true)
	worker.cfg.EnableCluster, worker.cfg.NodeRole = true, config.NodeRoleWorker
	worker.cluster = &uncarryCluster{fakeTokenCluster: newFakeTokenCluster()}
	if _, err := worker.UncarryAPITokens(ctx, nil, true); !errors.Is(err, ErrAPITokenInvalid) {
		t.Fatalf("a worker: %v", err)
	}
	bare := newTokenService(t, true)
	bare.cfg.EnableCluster = true
	bare.cluster = cluster.NewNoop("n", "http://n", "")
	if _, err := bare.UncarryAPITokens(ctx, nil, true); !errors.Is(err, ErrAPITokensUnavailable) {
		t.Fatalf("no replicated store: %v", err)
	}

	svc := newTokenService(t, true)
	svc.cfg.EnableCluster = true
	fc := &uncarryCluster{fakeTokenCluster: newFakeTokenCluster()}
	svc.cluster = fc
	many := make([]string, identity.MaxTokenUncarryIDs+1)
	for i := range many {
		many[i] = fmt.Sprintf("tok_%012d", i)
	}
	for _, tc := range []struct {
		name string
		ids  []string
		all  bool
	}{
		{"nothing named", nil, false},
		{"ids and all", []string{"tok_aaaaaaaaaaaa"}, true},
		{"not an id", []string{"tok_short"}, false},
		{"past the bound", many, false},
	} {
		if _, err := svc.UncarryAPITokens(ctx, tc.ids, tc.all); !errors.Is(err, ErrAPITokenInvalid) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if len(fc.reqs) != 0 {
		t.Fatalf("a refused uncarry reached the cluster: %v", fc.reqs)
	}

	rec, err := svc.UncarryAPITokens(ctx, []string{" tok_aaaaaaaaaaaa", "tok_bbbbbbbbbbbb"}, false)
	if err != nil || rec.GenerationID != "gen-b" || !slices.Equal(rec.IDs, []string{"tok_aaaaaaaaaaaa", "tok_bbbbbbbbbbbb"}) {
		t.Fatalf("uncarry = %+v, %v", rec, err)
	}
	if rec, err := svc.UncarryAPITokens(ctx, nil, true); err != nil || !rec.All {
		t.Fatalf("all = %+v, %v", rec, err)
	}

	for _, tc := range []struct {
		err  error
		want error
	}{
		{cluster.ErrTokenUncarryGeneration, ErrAPITokenUncarryGeneration},
		{identity.ErrTokenUncarryInvalid, ErrAPITokenInvalid},
		{cluster.ErrClusterVersion, ErrAPITokenClusterVersion},
		{errors.New("no leader"), ErrAPITokensUnavailable},
	} {
		fc.err = fmt.Errorf("%w: detail", tc.err)
		if _, err := svc.UncarryAPITokens(ctx, nil, true); !errors.Is(err, tc.want) {
			t.Errorf("%v: %v, want %v", tc.err, err, tc.want)
		}
	}
	fc.err, fc.none = nil, true
	if _, err := svc.UncarryAPITokens(ctx, nil, true); !errors.Is(err, ErrAPITokensUnavailable) {
		t.Fatalf("no record in the answer: %v", err)
	}
}
