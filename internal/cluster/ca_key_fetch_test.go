package cluster

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// neverAfter is a fetch clock that never fires: the fetch is off.
func neverAfter(time.Duration) <-chan time.Time { return nil }

// fireAfter is a fetch clock that fires at once and records each wait.
type fireAfter struct {
	mu    sync.Mutex
	waits []time.Duration
	// stop, when set, ends the loop at the n-th wait instead of firing.
	stop   int
	cancel context.CancelFunc
}

func (f *fireAfter) after(d time.Duration) <-chan time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waits = append(f.waits, d)
	if f.stop > 0 && len(f.waits) >= f.stop {
		f.cancel()
		return nil
	}
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func (f *fireAfter) got() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Duration(nil), f.waits...)
}

// #2473 option 1: the loop tries until the key is held, waiting 10 s, then
// twice as long each time, up to 10 min; it stops at once when it holds
// the key, and when the server closes.
func TestFetchCAKeyLoop(t *testing.T) {
	keepCAKeyHeldSource(t)
	for _, tc := range []struct {
		name string
		// setup prepares the server before the loop.
		setup     func(t *testing.T, c *Cluster)
		stop      int // cancel at this wait; 0 runs to the end
		wantWaits []time.Duration
		wantHeld  bool
		wantLog   string
	}{
		{
			name:      "the key turns up in the CA store: one try",
			setup:     func(t *testing.T, c *Cluster) { saveCA(t, c, mustSharedCA(t)) },
			wantWaits: []time.Duration{10 * time.Second},
			wantHeld:  true,
			wantLog:   "this server holds the CA key now",
		},
		{
			// No gossip: no other server to ask. Every try fails, the wait
			// doubles to its cap, and closing ends the loop.
			name: "no server to ask: backs off to the cap until closed",
			stop: 9,
			wantWaits: []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second,
				160 * time.Second, 320 * time.Second, 10 * time.Minute, 10 * time.Minute, 10 * time.Minute},
			wantLog: "If no server holds it, run `sudo sandboxd adopt --ca-key <file>`",
		},
		{
			// Never written over: a person has to look at it.
			name:      "another cluster's CA in the store: refused, tried again",
			setup:     func(t *testing.T, c *Cluster) { saveCA(t, c, mustCA(t)) },
			stop:      3,
			wantWaits: []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second},
			wantLog:   "not this cluster's CA",
		},
		{
			// adopt installed a key while the loop waited.
			name: "adopt got there first",
			setup: func(t *testing.T, c *Cluster) {
				if _, _, err := c.ensureCAKey(context.Background(), c.tls.caPEM, string(sharedCAKeyPEM(t))); err != nil {
					t.Fatal(err)
				}
			},
			wantWaits: []time.Duration{10 * time.Second},
			wantHeld:  true,
		},
		{
			name:      "external-CA mode: nothing to fetch",
			setup:     func(_ *testing.T, c *Cluster) { c.cfg.ClusterExternalCA = true },
			wantWaits: []time.Duration{10 * time.Second},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := edgeCluster(t, "fetch-1")
			var logs bytes.Buffer
			c.logger = slog.New(slog.NewTextHandler(&logs, nil))
			if tc.setup != nil {
				tc.setup(t, c)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clock := &fireAfter{stop: tc.stop, cancel: cancel}
			done := make(chan struct{})
			go func() { c.fetchCAKeyLoop(ctx, clock.after); close(done) }()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatalf("the loop did not end; waits %v", clock.got())
			}
			if got := clock.got(); !equalDurations(got, tc.wantWaits) {
				t.Fatalf("waits %v, want %v", got, tc.wantWaits)
			}
			if held := c.ca.get() != nil; held != tc.wantHeld {
				t.Fatalf("held %v, want %v", held, tc.wantHeld)
			}
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Fatalf("log lacks %q:\n%s", tc.wantLog, logs.String())
			}
		})
	}
}

// The latch and the single flight: once held, a call is one load, even
// with no TLS left to read; a fetch installs the key once however many
// callers wait; a server with no TLS cannot fetch.
func TestEnsureCAKeyReady(t *testing.T) {
	keepCAKeyHeldSource(t)
	ctx := context.Background()
	var nilCluster *Cluster
	if err := nilCluster.EnsureCAKeyReady(ctx); err != nil {
		t.Fatalf("nil cluster: %v", err)
	}
	if err := (&Cluster{}).EnsureCAKeyReady(ctx); err == nil || !strings.Contains(err.Error(), "no cluster TLS material") {
		t.Fatalf("no TLS: %v", err)
	}

	c := edgeCluster(t, "fetch-2")
	saveCA(t, c, mustSharedCA(t))
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- c.EnsureCAKeyReady(ctx) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent EnsureCAKeyReady: %v", err)
		}
	}
	if !c.caKeyReady.Load() || c.ca.get() == nil {
		t.Fatal("not latched after the key came from the store")
	}
	// Latched: no TLS and no store needed any more.
	c.tls, c.cfg.ClusterCADir = nil, ""
	if err := c.EnsureCAKeyReady(ctx); err != nil {
		t.Fatalf("latched call: %v", err)
	}

	// The slow path finds a key adopt installed after the latch was read.
	d := edgeCluster(t, "fetch-3")
	d.ca.set(mustSharedCA(t))
	if err := d.EnsureCAKeyReady(ctx); err != nil || !d.caKeyReady.Load() {
		t.Fatalf("a held key: %v, latched %v", err, d.caKeyReady.Load())
	}
}

// startJoinService starts the fetch only on a server whose CA store has no
// ca.key: not when it holds one, not when the store is unreadable or holds
// another cluster's CA (a person must look), not without a store, and
// never in external-CA mode. Close stops it.
func TestStartJoinServiceStartsCAKeyFetch(t *testing.T) {
	keepCAKeyHeldSource(t)
	for _, tc := range []struct {
		name       string
		setup      func(t *testing.T, c *Cluster)
		wantFetch  bool
		wantLatch  bool
		wantSigner bool
	}{
		{name: "no ca.key in the store", wantFetch: true},
		{name: "this cluster's key in the store", setup: func(t *testing.T, c *Cluster) { saveCA(t, c, mustSharedCA(t)) }, wantLatch: true, wantSigner: true},
		{name: "another cluster's CA in the store", setup: func(t *testing.T, c *Cluster) { saveCA(t, c, mustCA(t)) }},
		{name: "an unreadable store", setup: func(t *testing.T, c *Cluster) {
			saveCA(t, c, mustSharedCA(t))
			if err := os.Remove(filepath.Join(c.cfg.ClusterCADir, caStoreCertFile)); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "no CA store set", setup: func(_ *testing.T, c *Cluster) { c.cfg.ClusterCADir = "" }},
		{name: "external-CA mode", setup: func(_ *testing.T, c *Cluster) { c.cfg.ClusterExternalCA = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := edgeCluster(t, "fetch-4")
			c.caKeyFetchAfter = neverAfter
			if tc.setup != nil {
				tc.setup(t, c)
			}
			c.startJoinService()
			defer func() { _ = c.Close() }()
			if got := c.caKeyFetchStop != nil; got != tc.wantFetch {
				t.Fatalf("fetch started %v, want %v", got, tc.wantFetch)
			}
			if c.caKeyReady.Load() != tc.wantLatch || (c.ca.get() != nil) != tc.wantSigner {
				t.Fatalf("latched %v signer %v", c.caKeyReady.Load(), c.ca.get() != nil)
			}
		})
	}
	// With no fetch clock set, the loop runs on time.After: its first try
	// is 10 s away, so closing at once ends it.
	c := edgeCluster(t, "fetch-5")
	c.startJoinService()
	if c.caKeyFetchStop == nil {
		t.Fatal("no fetch with the default clock")
	}
	_ = c.Close()
}

// The issue's case, end to end on two real servers: the follower joined
// with no CA key, and no one runs adopt on it. Once the seed holds the
// key, the follower's own loop fetches it over 7002 mTLS, writes it to its
// CA store and says so over gossip; then it signs renewals itself.
func TestKeylessServerFetchesCAKeyByItself(t *testing.T) {
	if testing.Short() {
		t.Skip("starts two raft nodes")
	}
	keepCAKeyHeldSource(t)
	seedCA := filepath.Join(t.TempDir(), "seed-ca")
	leader, cleanup := newJoinTestCluster(t, "fetch-seed", true, nil, joinClusterOpts{caDir: seedCA})
	defer cleanup()
	waitForLeader(t, leader, 10*time.Second)
	// The follower tries every 20 ms: the test owns its clock.
	fast := func(time.Duration) <-chan time.Time { return time.After(20 * time.Millisecond) }
	followerCA := filepath.Join(t.TempDir(), "follower-ca")
	follower, cleanupF := newJoinTestCluster(t, "fetch-f", false, []string{leader.gossip.selfGossipAddr},
		joinClusterOpts{caDir: followerCA, caKeyFetch: fast})
	defer cleanupF()
	waitForSteadyVoter(t, leader, follower, 15*time.Second)
	waitForFollowerToReachLeader(t, follower, "fetch-seed", 10*time.Second)
	if follower.caKeyFetchStop == nil {
		t.Fatal("a keyless server started no fetch")
	}
	// No key anywhere yet: the follower keeps trying and holds nothing.
	time.Sleep(200 * time.Millisecond)
	if follower.ca.get() != nil {
		t.Fatal("the follower holds a key no server had")
	}
	// The seed gets the key (its adopt, as on a cluster joined the old
	// CSR way). Nothing is run on the follower. A two-voter Raft can lose
	// its leader for a moment under load (-race): the adopt's join write
	// then finds no leader to send to, so adopt again, as a person would.
	// Adopt is idempotent, and its write goes to whichever node leads.
	deadline := time.Now().Add(writeAfterVoterJoinsWait)
	for {
		_, err := leader.Adopt(context.Background(), AdoptRequest{CAKey: string(sharedCAKeyPEM(t))})
		if err == nil {
			break
		}
		// The leader the write went to may have stepped down too: its
		// answer carries the same words.
		lost := errors.Is(err, ErrNotLeader) || strings.Contains(err.Error(), ErrNotLeader.Error())
		if !lost || !time.Now().Before(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	waitFor(t, 10*time.Second, "the follower fetches the CA key by itself", func() bool { return follower.ca.get() != nil })
	if _, err := os.Stat(filepath.Join(followerCA, caStoreKeyFile)); err != nil {
		t.Fatalf("the fetched key is not in the follower's CA store: %v", err)
	}
	waitFor(t, 5*time.Second, "the seed sees the follower hold the key", func() bool {
		m, ok := leader.LookupMember("fetch-f")
		return ok && m.CAKeyHeld != nil && *m.CAKeyHeld
	})
	// It signs: a renewal on the follower, in-process, same key, once its
	// FSM has the record the seed's adopt wrote.
	waitFor(t, 5*time.Second, "the follower's FSM has its admitted record", func() bool {
		_, ok := follower.AdmittedNode("fetch-f")
		return ok
	})
	fLeaf, _ := follower.currentLeaf()
	csr, err := NewNodeCSR(mustTLSKey(t, follower), "fetch-f")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := follower.RenewNodeCert(context.Background(), "fetch-f", fLeaf, csr)
	if err != nil {
		t.Fatalf("renew on the follower: %v", err)
	}
	if rl, err := firstPEMCertificate([]byte(resp.NodeCert)); err != nil || CertKeyHash(rl) != CertKeyHash(fLeaf) {
		t.Fatalf("renewed cert: %v", err)
	}
}

func saveCA(t *testing.T, c *Cluster, ca *ClusterCA) {
	t.Helper()
	if err := SaveClusterCA(c.cfg.ClusterCADir, ca); err != nil {
		t.Fatal(err)
	}
}

func equalDurations(a, b []time.Duration) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
