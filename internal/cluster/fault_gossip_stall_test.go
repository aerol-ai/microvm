package cluster

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aerol-ai/microvm/pkg/models"
	"github.com/hashicorp/memberlist"
)

// stallTransport is a memberlist transport that, while stalled, neither
// hears nor sends anything: the server is up, but its gossip does not
// answer, as a process starved of CPU does not. Raft and everything else
// on the server go on.
type stallTransport struct {
	*memberlist.NetTransport
	stalled atomic.Bool
	packets chan *memberlist.Packet
	streams chan net.Conn
	// closing closes when Shutdown starts: from then on the pumps drop
	// what they read, since memberlist no longer reads it. They keep
	// reading until done, because the inner transport's listeners block
	// on an unread send, and its Shutdown waits for them.
	closing, done chan struct{}
	once          sync.Once
}

func newStallTransport(c *memberlist.Config) (*stallTransport, error) {
	inner, err := memberlist.NewNetTransport(&memberlist.NetTransportConfig{
		BindAddrs: []string{c.BindAddr},
		BindPort:  c.BindPort,
		Logger:    log.New(io.Discard, "", 0),
	})
	if err != nil {
		return nil, err
	}
	s := &stallTransport{NetTransport: inner, packets: make(chan *memberlist.Packet), streams: make(chan net.Conn),
		closing: make(chan struct{}), done: make(chan struct{})}
	go func() {
		for {
			select {
			case <-s.done:
				return
			case p := <-inner.PacketCh():
				if s.stalled.Load() {
					continue
				}
				select {
				case s.packets <- p:
				case <-s.closing:
				}
			}
		}
	}()
	go func() {
		for {
			select {
			case <-s.done:
				return
			case conn := <-inner.StreamCh():
				if s.stalled.Load() {
					_ = conn.Close()
					continue
				}
				select {
				case s.streams <- conn:
				case <-s.closing:
					_ = conn.Close()
				}
			}
		}
	}()
	return s, nil
}

func (s *stallTransport) PacketCh() <-chan *memberlist.Packet { return s.packets }

func (s *stallTransport) StreamCh() <-chan net.Conn { return s.streams }

func (s *stallTransport) WriteTo(b []byte, addr string) (time.Time, error) {
	if s.stalled.Load() {
		return time.Now(), nil
	}
	return s.NetTransport.WriteTo(b, addr)
}

func (s *stallTransport) WriteToAddress(b []byte, a memberlist.Address) (time.Time, error) {
	if s.stalled.Load() {
		return time.Now(), nil
	}
	return s.NetTransport.WriteToAddress(b, a)
}

func (s *stallTransport) DialTimeout(addr string, timeout time.Duration) (net.Conn, error) {
	if s.stalled.Load() {
		return nil, errStalledGossip
	}
	return s.NetTransport.DialTimeout(addr, timeout)
}

func (s *stallTransport) DialAddressTimeout(a memberlist.Address, timeout time.Duration) (net.Conn, error) {
	if s.stalled.Load() {
		return nil, errStalledGossip
	}
	return s.NetTransport.DialAddressTimeout(a, timeout)
}

func (s *stallTransport) Shutdown() error {
	var err error
	s.once.Do(func() {
		close(s.closing)
		err = s.NetTransport.Shutdown()
		close(s.done)
	})
	return err
}

var errStalledGossip = errors.New("test: gossip stalled")

// installStallTransports gives every server this test starts a
// stallTransport, by memberlist name. The hook is package state, so the
// test must not run in parallel.
func installStallTransports(t *testing.T) map[string]*stallTransport {
	t.Helper()
	var mu sync.Mutex
	out := make(map[string]*stallTransport)
	saved := testTuneMemberlist
	t.Cleanup(func() { testTuneMemberlist = saved })
	testTuneMemberlist = func(c *memberlist.Config) {
		if saved != nil {
			saved(c)
		}
		s, err := newStallTransport(c)
		if err != nil {
			t.Fatalf("gossip transport for %s: %v", c.Name, err)
		}
		c.Transport = s
		mu.Lock()
		out[c.Name] = s
		mu.Unlock()
	}
	return out
}

// #2809: the leader-change fault test ended reserves "without a verdict"
// when the leader refused them with "the chosen worker is not an alive
// placement target". Under CPU starvation the target missed its gossip
// probes (100 ms apart, 50 ms timeout, 200 ms suspicion with the test
// timers), so the leader's gossip listed it dead until it was seen alive
// again (28 of 200 load runs on main failed that way). That
// refusal is a verdict the product gives on purpose: the leader's
// admission takes no reservation onto a worker gossip lists dead, writes
// nothing, and the router answers 503 with Retry-After. The test counted
// only "granted" and "refused for capacity" as verdicts and did not retry
// it.
//
// Here the target's gossip is stalled outright, with no CPU load.
func TestFaultReserveOntoAWorkerGossipListsDead(t *testing.T) {
	stalls := installStallTransports(t)
	fc := newFaultCluster(t, "gsd", 3)
	leader := fc.leader()
	var target *faultServer
	for _, s := range fc.servers {
		if s != leader {
			target = s
			break
		}
	}
	fc.setLease(target.id, staticCapacity(4))
	tc := target.cluster()
	placementTarget := PlacementTarget{NodeID: tc.nodeID, APIURL: tc.apiURL, DataPlaneHost: tc.dataPlaneHost}
	spec := &models.CreateSandboxRequest{Image: "alpine", CPU: 1, MemoryMB: 64, DiskGB: 1}
	reserve := func(ctx context.Context, id, inc string) error {
		return leader.cluster().ReserveOnTarget(ctx, id, placementTarget, spec, PlacementSecrets{IncarnationID: inc}, leaderChangeTTL)
	}
	ctx, cancel := context.WithTimeout(context.Background(), faultWait)
	defer cancel()
	inc, err := MintIncarnationID()
	if err != nil {
		t.Fatal(err)
	}
	if err := reserve(ctx, "sb-gsd-live", inc); err != nil {
		t.Fatalf("reserve onto %s before the stall: %v", target.id, err)
	}

	stall := stalls[target.id]
	if stall == nil {
		t.Fatalf("no gossip transport recorded for %s", target.id)
	}
	stall.stalled.Store(true)
	waitFor(t, faultWait, "the leader's gossip to list "+target.id+" dead", func() bool {
		m, ok := leader.cluster().gossip.lookupMember(target.id)
		return ok && !m.Alive
	})

	// The leader's verdict: refused, nothing written.
	const id = "sb-gsd-stalled"
	if inc, err = MintIncarnationID(); err != nil {
		t.Fatal(err)
	}
	err = reserve(ctx, id, inc)
	if !refusedAsNotAlive(err) {
		t.Fatalf("reserve onto a worker gossip lists dead = %v, want the leader's %q refusal", err, "not an alive placement target")
	}
	if _, found := leader.cluster().PlacementOf(id); found {
		t.Fatalf("the refused reserve left a placement for %s", id)
	}
	// The harness's shared retry rule ends on it, which is how the
	// leader-change test ended such a reserve without a verdict.
	if faultRetryable(err) {
		t.Fatalf("faultRetryable(%v) = true; the leader-change rule exists because it is false", err)
	}

	// The leader-change rule retries it, like a client given a 503 with
	// Retry-After, and the reserve is granted once the target refutes.
	time.AfterFunc(500*time.Millisecond, func() { stall.stalled.Store(false) })
	refusals := 0
	err = retryFault(ctx, func(err error) (time.Duration, bool) {
		if refusedAsNotAlive(err) {
			refusals++
		}
		return leaderChangeRetry(err)
	}, func(ctx context.Context) error { return reserve(ctx, id, inc) })
	if err != nil {
		t.Fatalf("reserve retried past the stall = %v", err)
	}
	if refusals == 0 {
		t.Fatal("the retried reserve was never refused while the target's gossip was stalled")
	}
	p, found := leader.cluster().PlacementOf(id)
	if !found || !p.IsReserved() || p.OwnerNodeID != target.id || p.IncarnationID != inc {
		t.Fatalf("reservation %s after the refute: found=%v %+v", id, found, p)
	}
	t.Logf("refused %d times while %s's gossip was stalled, then granted", refusals, target.id)
}
