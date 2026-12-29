package daemon

import (
	"log/slog"
	"time"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/store"
	"github.com/aerol-ai/microvm/pkg/api/ingressproxy"
)

// tlsAskDeps wires Caddy's on-demand TLS ask handler: names resolve from
// the cluster's FSM index first, then this node's store; each OK ask is
// heard by the ask-span gauge and the certificate sweep (sweep); in
// cluster mode on a server, only the owner of the name's sandbox answers
// OK (tlsAskOwner).
func tlsAskDeps(cfg config.Config, cl cluster.Client, db *store.Store, logger *slog.Logger, budget ingressproxy.ACMEBudgetReserver, sweep ingressproxy.IssuanceObserver) ingressproxy.TLSAskDeps {
	return ingressproxy.TLSAskDeps{
		Resolver:    clusterAwareDomainResolver{cluster: cl, store: db},
		BaseDomain:  cfg.Domain,
		NegCacheTTL: 60 * time.Second,
		NegCacheCap: 10000,
		Logger:      logger,
		Budget:      budget,
		Tracker:     issuanceObservers{ingressproxy.DefaultIssuanceTracker(), sweep},
		Owner:       tlsAskOwner(cfg, cl),
	}
}

// tlsAskOwner is the TLS ask's owner check (#2624): with it, a node answers
// OK only for the custom domains whose sandbox it owns, so only the owner's
// Caddy orders or loads the name's certificate. The owner's sweep then sees
// every try's outcome, since the plugin keeps failures per node.
//
// Nil (no check) when:
//   - cluster mode is off: one node holds every sandbox;
//   - the node is not a server. Only a server runs the placement FSM
//     (cluster.New; any other node runs cluster.NewAgent), and only there
//     does the ask's resolver answer for every name in the cluster
//     (clusterAwareDomainResolver reads the FSM index). An agent resolves
//     from its own store, which holds rows only for the sandboxes it runs.
//     Its OwnerOf is also a call to a server, and the ask must stay
//     in-process.
func tlsAskOwner(cfg config.Config, cl cluster.Client) ingressproxy.SandboxOwnerChecker {
	if !cfg.EnableCluster || !cfg.IsServer() || cl == nil {
		return nil
	}
	return clusterSandboxOwner{cluster: cl}
}

// clusterSandboxOwner answers from the local FSM's placement row: an
// in-memory read on a server, no Raft apply and no call to another node.
type clusterSandboxOwner struct {
	cluster cluster.Client
}

// OwnsSandbox implements ingressproxy.SandboxOwnerChecker. No placement
// (cluster.ErrUnknownSandbox) or an orphaned one (cluster.ErrOrphaned) is an
// error: the owner is not known here yet.
func (o clusterSandboxOwner) OwnsSandbox(sandboxID string) (bool, error) {
	owner, err := o.cluster.OwnerOf(sandboxID)
	if err != nil {
		return false, err
	}
	return owner.IsSelf, nil
}
