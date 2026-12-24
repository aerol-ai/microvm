package cluster

// The node side of the capacity push (capacity_push.go): a gateway or
// worker behind the link that owns sandboxes sends its snapshot to every
// orchestrator node in its link view, once a round.

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/loglimit"
	"github.com/aerol-ai/microvm/pkg/capacity"
)

// capacityPushTimeout bounds one push to one orchestrator node: under the
// default 5 s interval, so a round ends before the next tick, and twice the
// pull's full timeout, since a push crosses a gateway and the WAN.
const capacityPushTimeout = 4 * time.Second

// capacityPusher is a node's push loop.
type capacityPusher struct {
	// source is what this node pushes: the snapshot its /v1/capacity gives
	// a server (Service.Capacity), set at boot. Until then it pushes
	// nothing.
	source atomic.Pointer[func() capacity.Snapshot]
	// servers are the orchestrator nodes in view; send pushes to one.
	servers func() []Member
	// leader is the leader in view, or ""; nil reads none.
	leader  func() string
	send    func(ctx context.Context, server Member, p CapacityPush) (CapacityPushMark, error)
	logger  *slog.Logger
	failLog loglimit.Limiter
	// marks is each orchestrator node's answer to the last push to it.
	// Only the push loop touches it.
	marks map[string]CapacityPushMark
	// boot names this process in its pushes, and count numbers its
	// rounds, so a server can drop a push that arrives after a newer one
	// (CapacityPush.Boot). Only the push loop touches count.
	boot  string
	count uint64
}

// capacityPushLeaderCheck is how often the push loop looks for a new
// leader in its view between rounds. Reading the view is cheap, and the
// view itself changes at most once a link sync.
var capacityPushLeaderCheck = 250 * time.Millisecond

// run pushes a round every interval, and at once when the view names a
// new leader. Every orchestrator node takes the pushes, but one that has
// just become leader may hold no lease for this node yet: it refuses a
// push until a gateway's report lists the node there (checkCapacityPush).
// Its creates wait on that lease, so it should not wait out the round
// (route-wall review P3).
//
// At most one such early round per interval, though: the view is the
// cell's, and a cell whose LeaderID flaps would otherwise make every
// worker push a round each leader check, four times a second, to every
// cell node (route-wall review round 2 P3). A flapping cell then costs
// twice the normal rate at most; a second real leader change within one
// interval waits for the next tick, as every change did before.
func (p *capacityPusher) run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	check := time.NewTicker(capacityPushLeaderCheck)
	defer check.Stop()
	early := false
	for {
		pushed := p.currentLeader()
		p.round(ctx)
		for waiting := true; waiting; {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				waiting, early = false, false
			case <-check.C:
				if l := p.currentLeader(); !early && l != "" && l != pushed {
					waiting, early = false, true
				}
			}
		}
	}
}

// currentLeader is the leader in view, or "".
func (p *capacityPusher) currentLeader() string {
	if p.leader == nil {
		return ""
	}
	return p.leader()
}

// round pushes one snapshot to every orchestrator node in view, at once,
// and keeps their answers. It returns when every push has ended.
func (p *capacityPusher) round(ctx context.Context) {
	fn := p.source.Load()
	if fn == nil || ctx.Err() != nil {
		return
	}
	servers := p.servers()
	if len(servers) == 0 {
		return
	}
	// Read after every answer to the last round arrived, so each mark sent
	// below was handed out before this read (capacity_push.go).
	snap := (*fn)()
	p.count++
	count := p.count
	next := make(map[string]CapacityPushMark, len(servers))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, s := range servers {
		prev := p.marks[s.NodeID]
		wg.Add(1)
		go func() {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, capacityPushTimeout)
			defer cancel()
			mark, err := p.send(pctx, s, CapacityPush{Snapshot: snap, Mark: prev, Boot: p.boot, Count: count})
			if err != nil {
				// The last mark stays true: it was handed out before any
				// later read. The server may have stored this push anyway.
				mark = prev
				if ctx.Err() == nil {
					agentCapacityPushFailures.Add(1)
					p.failLog.Warn(p.logger, s.NodeID, "cluster agent: capacity push failed", "server", s.NodeID, "error", err)
				}
			}
			mu.Lock()
			next[s.NodeID] = mark
			mu.Unlock()
		}()
	}
	wg.Wait()
	// A server that left the view starts again from no mark, which clears
	// nothing.
	p.marks = next
}

// SetCapacityPushSource sets what this node pushes to the orchestrator:
// the snapshot its /v1/capacity gives a server (Service.Capacity). nil
// stops the pushes. A node that pushes nothing (flat mode, or no worker
// role) ignores it.
func (a *Agent) SetCapacityPushSource(fn func() capacity.Snapshot) {
	if a == nil || a.link == nil || a.link.push == nil {
		return
	}
	if fn == nil {
		a.link.push.source.Store(nil)
		return
	}
	a.link.push.source.Store(&fn)
}

// sendCapacityPush pushes to one orchestrator node over the link. The
// client wants the server role in the peer's certificate: the snapshot
// names the creates this node is admitting, for servers only.
func (a *Agent) sendCapacityPush(ctx context.Context, server Member, p CapacityPush) (CapacityPushMark, error) {
	body, err := json.Marshal(p)
	if err != nil {
		return CapacityPushMark{}, err
	}
	var mark CapacityPushMark
	client := a.serverClients.getWith(a.internalClient, server.NodeID, ServerClientForPeer)
	err = a.doHTTPRequest(ctx, client, strings.TrimRight(server.InternalURL, "/")+InternalCapacityPushPath, http.MethodPost, body, &mark)
	return mark, err
}
