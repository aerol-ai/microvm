package cluster

import (
	"context"
	"time"
)

// A server with no CA key fetches it by itself (#2473, option 1).
//
// Every join and every certificate renewal is signed with the cluster CA
// key, by a server that holds it (D5: servers hold the key). A server that
// joined with a token got it in the join answer. A server that joined the
// old CSR way (cluster-join.sh with cluster-sign-node.sh) never did, and
// before this only `sandboxd adopt`, run by a person, fetched it. So on such
// a cluster the seed could be the only holder, and losing the seed's
// machine stopped every join and renewal; once the 90-day certificates ran
// out, Raft stopped too.
//
// Now a server whose CA store has no ca.key asks the other servers for it
// in the background, the way adopt does (ensureCAKey: POST
// /v1/cluster/internal/ca-key over 7002 mTLS; CAKeyForPeer answers only a
// configured Raft server whose admitted role, if any, is server). It
// retries until it holds the key, so an affected cluster heals after the
// upgrade while any holder runs.
//
// Best effort and off every boot path: startJoinService starts the loop
// and returns; the first try is caKeyFetchFirst after start, when gossip
// has had time to find the other servers. EnsureCAKeyReady is the lazy
// bootstrap pattern (EnsureLayer4Ready in internal/service): an
// atomic.Bool latch makes the steady state one load, and caKeyFetchMu lets
// one fetch or install run at a time, adopt's included.
//
// Only a server whose store has no ca.key at all fetches. An unreadable
// store, or one holding another cluster's CA, is left for a person:
// startJoinService logs it, and writing over it here would hide that. In
// external-CA mode no node holds a key, by design, so nothing runs.

const (
	// caKeyFetchFirst is the wait before the first try.
	caKeyFetchFirst = 10 * time.Second
	// caKeyFetchMax caps the wait between tries; it doubles from
	// caKeyFetchFirst. With no holder alive, the warning repeats this
	// often, next to the SandboxdClusterCAKeyOnTooFewServers alert.
	caKeyFetchMax = 10 * time.Minute
	// caKeyFetchTimeout bounds one try across every server.
	caKeyFetchTimeout = 30 * time.Second
)

// EnsureCAKeyReady makes sure this server holds the cluster CA key: from
// its CA store, else from another server. A no-op in external-CA mode,
// and once the key is held.
func (c *Cluster) EnsureCAKeyReady(ctx context.Context) error {
	if c == nil || c.cfg.ClusterExternalCA || c.caKeyReady.Load() {
		return nil
	}
	c.caKeyFetchMu.Lock()
	defer c.caKeyFetchMu.Unlock()
	if c.caKeyReady.Load() {
		return nil
	}
	// adopt may have installed the key since the latch was read.
	if c.ca.get() == nil {
		_, caPEM, err := c.clusterCACert()
		if err != nil {
			return err
		}
		if _, _, err := c.ensureCAKeyLocked(ctx, caPEM, ""); err != nil {
			return err
		}
	}
	c.caKeyReady.Store(true)
	return nil
}

// startCAKeyFetch starts the background fetch; the returned func stops it.
func (c *Cluster) startCAKeyFetch() context.CancelFunc {
	after := c.caKeyFetchAfter
	if after == nil {
		after = time.After
	}
	ctx, cancel := context.WithCancel(context.Background())
	go c.fetchCAKeyLoop(ctx, after)
	return cancel
}

// fetchCAKeyLoop tries EnsureCAKeyReady until it holds the key or ctx
// ends, waiting caKeyFetchFirst, then twice as long each time, up to
// caKeyFetchMax. after is time.After; tests pass their own.
func (c *Cluster) fetchCAKeyLoop(ctx context.Context, after func(time.Duration) <-chan time.Time) {
	wait := caKeyFetchFirst
	for {
		select {
		case <-ctx.Done():
			return
		case <-after(wait):
		}
		try, cancel := context.WithTimeout(ctx, caKeyFetchTimeout)
		err := c.EnsureCAKeyReady(try)
		cancel()
		if err == nil {
			if c.logger != nil {
				c.logger.Info("cluster: this server holds the CA key now; it can sign joins and renewals", "dir", c.cfg.ClusterCADir)
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		wait = min(wait*2, caKeyFetchMax)
		if c.logger != nil {
			c.logger.Warn("cluster: this server holds no CA key and could not fetch one from another server; will retry. "+
				"If no server holds it, run `sudo sandboxd adopt --ca-key <file>` with a saved copy of ca.key",
				"retry_in", wait, "err", err)
		}
	}
}
