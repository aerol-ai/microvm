package worker

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aerol-ai/microvm/pkg/auditlog"
	"github.com/aerol-ai/microvm/pkg/egresspolicy"
	wasmengine "github.com/aerol-ai/microvm/pkg/wasm"
)

// EgressObserver is notified after a successful DialContext. Implementations
// must be non-blocking (or fire-and-forget); the dial path must not wait on
// audit I/O. Destination is host or host:port — never credentials.
type EgressObserver func(sandboxID, network, address string)

// EgressDenialObserver is notified when policy refuses a dial or a TLS
// hello (plans/egress-domain-filtering.md H5). Same non-blocking contract
// as EgressObserver; reason is one of the mediator's denial reasons.
type EgressDenialObserver func(sandboxID, network, address, reason string)

// NetMediator is the host-mediated TCP egress surface for UC-43. Guest WASI
// sockets (when wired) and host-side proxies dial through here so bytes and
// quota blocks are observable per sandbox.
type NetMediator struct {
	mu sync.RWMutex
	// sandboxID -> block flags
	blocked map[string]struct{ ingress, egress bool }
	usage   map[string]*workerNetUsage
	// observer is called after a successful dial (destination attribution).
	observer EgressObserver
	// denialObserver is called when policy refuses a connection (H5).
	denialObserver EgressDenialObserver
	// policies are the per-sandbox egress policies (P1-6); guard is the
	// operator dial guard. No policy keeps the open default.
	policies map[string]*egresspolicy.Policy
	guard    egresspolicy.DialGuard
	// upstream chains allowed names through the operator's proxy
	// (§5.10 PC-4); nil dials direct.
	upstream *egresspolicy.Upstream
	// learn holds the recordings of sandboxes that have been in learn
	// mode (P2-7). A recording outlives a switch to enforce, so the owner
	// can still read it; ForgetLearned drops it when the sandbox goes.
	learn map[string]*egresspolicy.Recorder
	// stopOperator ends the SB_EGRESS_OPERATOR_FILE poll (§5.10) that keeps
	// a running worker's floor, zone and upstream current; operatorDone
	// closes once it has. Both nil without the file.
	stopOperator context.CancelFunc
	operatorDone chan struct{}

	// conns are the live mediated connections per sandbox, each with the
	// destination it was admitted for, so a narrowed policy, an egress block
	// or a tightened operator guard closes the ones it no longer admits
	// (the gateway's registry, internal/egress/conns.go). An entry leaves
	// when its connection closes, and the engine closes every connection of
	// an instance it stops, so the registry holds only open sockets.
	connMu sync.Mutex
	conns  map[string]map[*meteredConn]struct{}

	// stopping is set when the worker is told to stop (SIGTERM, #2315).
	// From then on every new connection is refused, and the refusal is
	// recorded, so no connection goes out after the worker's last audit
	// write. stopMu orders that against a dial already past the first
	// check: refuseNewEgress takes it for writing, so a connection admitted
	// before has handed its record to the audit queue by then, and the stop
	// drain empties that queue after.
	stopMu   sync.RWMutex
	stopping atomic.Bool
	// stopOnce makes refuseNewEgress run once; a second call waits for
	// the first.
	stopOnce sync.Once

	// dials are the dials under way: past their first stop check, not yet
	// recorded. A dial's connect can finish well after the stop began (a
	// far destination answers its SYN late), and the last write would
	// then be over: the destination would see a connection the audit
	// trail does not. So refuseNewEgress cuts them (cancels their
	// context) and waits for their records, up to workerStopDialWait.
	dialMu sync.Mutex
	dials  map[*dialUnderWay]struct{}
	// dialsCounted: the stop stopped waiting for the dials still under
	// way and counted them as lost (worker_stopped). Such a dial records
	// nothing when it comes back, so it is not counted twice. Under
	// stopMu.
	dialsCounted bool
}

// dialUnderWay is one dial in m.dials.
type dialUnderWay struct {
	cancel context.CancelFunc
	// cut: the stop cancelled it.
	cut atomic.Bool
}

// workerStopDialWait bounds how long a stop waits for the dials it cut
// (refuseNewEgress). A cancelled connect or name lookup returns in well
// under a millisecond; one that does not is counted instead. It comes
// out of the 250 ms grace, before the drain (TestWorkerStopBudget).
const workerStopDialWait = 20 * time.Millisecond

// errDialStopping: the worker began to stop between a dial's admission
// and its connect(2). Reported as a worker_stopping refusal.
var errDialStopping = errors.New("wasm worker stopping")

func newNetMediator() *NetMediator {
	return &NetMediator{
		blocked: make(map[string]struct{ ingress, egress bool }),
		usage:   make(map[string]*workerNetUsage),
	}
}

// SetEgressObserver installs (or clears, when nil) the post-dial attribution
// callback. Safe to call concurrently with DialContext.
func (m *NetMediator) SetEgressObserver(obs EgressObserver) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.observer = obs
	m.mu.Unlock()
}

// SetEgressDenialObserver installs (or clears) the denial audit callback.
func (m *NetMediator) SetEgressDenialObserver(obs EgressDenialObserver) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.denialObserver = obs
	m.mu.Unlock()
}

func (m *NetMediator) observeDenial(sandboxID, network, address, reason string) {
	m.mu.RLock()
	obs := m.denialObserver
	m.mu.RUnlock()
	if obs != nil {
		obs(sandboxID, network, address, reason)
	}
}

func (m *NetMediator) egressObserver() EgressObserver {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.observer
}

func (m *NetMediator) usageFor(sandboxID string) *workerNetUsage {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.usage[sandboxID] == nil {
		m.usage[sandboxID] = &workerNetUsage{}
	}
	return m.usage[sandboxID]
}

func (m *NetMediator) SetBlocks(sandboxID string, blockIngress, blockEgress bool) {
	if sandboxID == "" {
		return
	}
	m.mu.Lock()
	if !blockIngress && !blockEgress {
		delete(m.blocked, sandboxID)
	} else {
		m.blocked[sandboxID] = struct{ ingress, egress bool }{ingress: blockIngress, egress: blockEgress}
	}
	m.mu.Unlock()
	if blockEgress {
		// A block stops bytes, not just new dials: the gateway closes a
		// newly blocked sandbox's proxied connections the same way.
		m.revalidate(sandboxID)
	}
}

// AddBlocks ORs blocks into the sandbox's current state; it never lifts one.
// Instantiation paths use it with the blocks carried in caps.
func (m *NetMediator) AddBlocks(sandboxID string, blockIngress, blockEgress bool) {
	if sandboxID == "" || (!blockIngress && !blockEgress) {
		return
	}
	m.mu.Lock()
	cur := m.blocked[sandboxID]
	m.blocked[sandboxID] = struct{ ingress, egress bool }{ingress: cur.ingress || blockIngress, egress: cur.egress || blockEgress}
	m.mu.Unlock()
	if blockEgress {
		m.revalidate(sandboxID)
	}
}

func (m *NetMediator) egressBlocked(sandboxID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.blocked[sandboxID]
	return ok && b.egress
}

func (m *NetMediator) ingressBlocked(sandboxID string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	b, ok := m.blocked[sandboxID]
	return ok && b.ingress
}

// DialContext dials address when egress is allowed and counts bytes in/out.
// On success, the EgressObserver (if any) is invoked asynchronously with the
// destination — attribution must not block the dial path. Per-destination
// bytes stay best-effort; aggregate totals use DrainUsage / netstats.
func (m *NetMediator) DialContext(ctx context.Context, sandboxID, network, address string) (net.Conn, error) {
	if m.egressBlocked(sandboxID) {
		return nil, wasmengine.ErrNetworkEgressBlocked
	}
	dctx, dial, ok := m.beginDial(ctx)
	if !ok {
		return nil, m.refuseStopping(sandboxID, network, address)
	}
	defer dial.cancel()
	var conn net.Conn
	var dest connDest
	var err error
	if p := m.policyFor(sandboxID); p != nil {
		conn, dest, err = m.policyDial(dctx, sandboxID, p, network, address)
	} else {
		conn, dest, err = m.openDial(dctx, network, address)
	}
	// Admission and the record happen under stopMu, so a stop either comes
	// first (the connection is closed and refused) or waits for the record
	// to be queued. The dial itself is outside it: a stop never waits on
	// the network, only for a dial it cut to come back (refuseNewEgress).
	m.stopMu.RLock()
	defer m.stopMu.RUnlock()
	m.endDial(dial)
	if m.stopping.Load() {
		return nil, m.stoppedDial(dial, conn, err, sandboxID, network, address)
	}
	if err != nil {
		var denied *wasmengine.EgressDeniedError
		if errors.As(err, &denied) {
			m.observeDenial(sandboxID, network, address, denied.Reason)
		}
		return nil, err
	}
	mc, err := m.track(sandboxID, dest, conn)
	if err != nil {
		return nil, err
	}
	if obs := m.egressObserver(); obs != nil {
		// Observer is responsible for non-blocking enqueue (bounded pool).
		obs(sandboxID, network, address)
	}
	return mc, nil
}

// beginDial admits a dial past the first stop check and puts it in
// m.dials, with a context the stop can cancel. false: the worker is
// stopping.
func (m *NetMediator) beginDial(ctx context.Context) (context.Context, *dialUnderWay, bool) {
	m.stopMu.RLock()
	defer m.stopMu.RUnlock()
	if m.stopping.Load() {
		return nil, nil, false
	}
	dctx, cancel := context.WithCancel(ctx)
	d := &dialUnderWay{cancel: cancel}
	m.dialMu.Lock()
	if m.dials == nil {
		m.dials = make(map[*dialUnderWay]struct{})
	}
	m.dials[d] = struct{}{}
	m.dialMu.Unlock()
	return dctx, d, true
}

// endDial takes d out of m.dials. Under stopMu for reading, with d's
// record: the stop's count (refuseNewEgress) sees a dial either still
// under way or recorded.
func (m *NetMediator) endDial(d *dialUnderWay) {
	m.dialMu.Lock()
	delete(m.dials, d)
	m.dialMu.Unlock()
}

// dialsUnderWay is how many dials are under way.
func (m *NetMediator) dialsUnderWay() int {
	m.dialMu.Lock()
	defer m.dialMu.Unlock()
	return len(m.dials)
}

// stoppedDial is the end of a dial that comes back after the stop began.
// A connection is closed, never admitted. The dial is recorded as the
// stop's refusal (worker_stopping) when it connected or the stop cut it,
// and as its policy denial when it was one. One that failed on its own
// (refused by the destination, the guest's own cancel) records nothing,
// as before the stop. One the stop counted already records nothing.
func (m *NetMediator) stoppedDial(d *dialUnderWay, conn net.Conn, err error, sandboxID, network, address string) error {
	if conn != nil {
		_ = conn.Close()
	}
	var denied *wasmengine.EgressDeniedError
	switch {
	case m.dialsCounted:
		return stoppingDenial(address)
	case errors.As(err, &denied):
		m.observeDenial(sandboxID, network, address, denied.Reason)
		return err
	case err == nil || d.cut.Load() || errors.Is(err, errDialStopping):
		return m.refuseStopping(sandboxID, network, address)
	}
	return err
}

// stopControl runs c, then refuses the connect if the worker began to
// stop meanwhile. The stop's cancel does not stop a connect(2) that
// starts after it (net.Dialer checks its context only before Control),
// and c can take a while.
func (m *NetMediator) stopControl(c func(network, address string, rc syscall.RawConn) error) func(network, address string, rc syscall.RawConn) error {
	return func(network, address string, rc syscall.RawConn) error {
		if err := c(network, address, rc); err != nil {
			return err
		}
		if m.stopping.Load() {
			return errDialStopping
		}
		return nil
	}
}

// refuseNewEgress makes every later dial fail, as a recorded denial
// (worker_stopping). Then it cuts the dials under way (cancels them) and
// waits for each to come back and record itself, up to
// workerStopDialWait. The ones still out then are counted as lost
// (worker_stopped, under no sandbox) and record nothing later. So once it
// returns, every dial admitted before is in the audit queue or in the
// count, and the drain after it takes both.
func (m *NetMediator) refuseNewEgress() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() {
		m.stopMu.Lock()
		m.stopping.Store(true)
		m.stopMu.Unlock()
		// After the store, no dial joins m.dials.
		m.dialMu.Lock()
		for d := range m.dials {
			d.cut.Store(true)
			d.cancel()
		}
		m.dialMu.Unlock()
		deadline := time.Now().Add(workerStopDialWait)
		for m.dialsUnderWay() > 0 && time.Now().Before(deadline) {
			time.Sleep(50 * time.Microsecond)
		}
		m.stopMu.Lock()
		defer m.stopMu.Unlock()
		if n := m.dialsUnderWay(); n > 0 {
			m.dialsCounted = true
			workerEgressSpill.Load().noteLoss("", "", auditlog.LossWorkerStopped, int64(n))
		}
	})
}

// refuseStopping records and returns a stopping worker's refusal.
func (m *NetMediator) refuseStopping(sandboxID, network, address string) error {
	m.observeDenial(sandboxID, network, address, reasonWorkerStopping)
	return stoppingDenial(address)
}

// stoppingDenial is a stopping worker's refusal of address.
func stoppingDenial(address string) error {
	denied := &wasmengine.EgressDeniedError{Host: address, Reason: reasonWorkerStopping}
	if d, err := parseDest(address); err == nil {
		denied.Host, denied.Port = d.host, d.port
	}
	return denied
}

// track registers a mediated connection against its sandbox, then confirms
// its admission still holds. A policy, block or guard change that landed
// while the dial was in flight scanned the registry before this connection
// was in it, so it is re-decided here against the current state; a change
// after registration finds it in the registry.
func (m *NetMediator) track(sandboxID string, dest connDest, conn net.Conn) (net.Conn, error) {
	mc := &meteredConn{Conn: conn, usage: m.usageFor(sandboxID), m: m, sandboxID: sandboxID, dest: dest}
	m.connMu.Lock()
	if m.conns == nil {
		m.conns = map[string]map[*meteredConn]struct{}{}
	}
	if m.conns[sandboxID] == nil {
		m.conns[sandboxID] = map[*meteredConn]struct{}{}
	}
	m.conns[sandboxID][mc] = struct{}{}
	m.connMu.Unlock()
	if !admits(m.admissionState(sandboxID), dest) {
		_ = mc.Close()
		return nil, wasmengine.ErrNetworkEgressBlocked
	}
	return mc, nil
}

func (m *NetMediator) untrack(c *meteredConn) {
	m.connMu.Lock()
	defer m.connMu.Unlock()
	delete(m.conns[c.sandboxID], c)
	if len(m.conns[c.sandboxID]) == 0 {
		delete(m.conns, c.sandboxID)
	}
}

// admission is what a sandbox's connections are decided against.
type admission struct {
	blocked bool
	policy  *egresspolicy.Policy
	guard   egresspolicy.DialGuard
}

func (m *NetMediator) admissionState(sandboxID string) admission {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return admission{blocked: m.blocked[sandboxID].egress, policy: m.policies[sandboxID], guard: m.guard}
}

// revalidate closes the sandbox's live connections that an egress block, its
// current policy or the operator guard would not admit now.
func (m *NetMediator) revalidate(sandboxID string) {
	a := m.admissionState(sandboxID)
	m.connMu.Lock()
	var victims []*meteredConn
	for c := range m.conns[sandboxID] {
		if !admits(a, c.dest) {
			victims = append(victims, c)
		}
	}
	m.connMu.Unlock()
	// Closed outside connMu: Close unregisters, which takes it again.
	for _, c := range victims {
		_ = c.Close()
	}
}

// revalidateAll re-decides every sandbox's live connections: a guard change
// binds all of them.
func (m *NetMediator) revalidateAll() {
	m.connMu.Lock()
	ids := make([]string, 0, len(m.conns))
	for id := range m.conns {
		ids = append(ids, id)
	}
	m.connMu.Unlock()
	for _, id := range ids {
		m.revalidate(id)
	}
}

// meteredConn counts a mediated connection's bytes and keeps it in the
// mediator's registry until it closes.
type meteredConn struct {
	net.Conn
	usage *workerNetUsage

	m         *NetMediator
	sandboxID string
	dest      connDest
	once      sync.Once
	closeErr  error
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.usage.bytesIn.Add(int64(n))
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.usage.bytesOut.Add(int64(n))
	}
	return n, err
}

// Close closes the connection once, whether the guest or a revocation gets
// there first, and drops it from the registry.
func (c *meteredConn) Close() error {
	c.once.Do(func() {
		c.closeErr = c.Conn.Close()
		c.m.untrack(c)
	})
	return c.closeErr
}

// Copy counts bytes moved through the mediator for tests and host proxies.
func (m *NetMediator) Copy(sandboxID string, dst io.Writer, src io.Reader, outbound bool) (int64, error) {
	u := m.usageFor(sandboxID)
	if outbound && m.egressBlocked(sandboxID) {
		return 0, wasmengine.ErrNetworkEgressBlocked
	}
	if !outbound && m.ingressBlocked(sandboxID) {
		return 0, errors.New("network ingress blocked by quota")
	}
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if outbound {
				u.bytesOut.Add(int64(n))
			} else {
				u.bytesIn.Add(int64(n))
			}
			written, writeErr := dst.Write(buf[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return total, nil
			}
			return total, readErr
		}
	}
}

// DrainUsage returns and clears accumulated socket bytes for sandboxID.
func (m *NetMediator) DrainUsage(sandboxID string) (in, out int64) {
	u := m.usageFor(sandboxID)
	return u.bytesIn.Swap(0), u.bytesOut.Swap(0)
}
