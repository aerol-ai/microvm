package cluster

// The gateway entry (BYOC Phase 1 item 3).
//
// Workers never dial Aerol (ER7). A worker reaches an orchestrator node by
// dialing a gateway's entry listener inside the data plane and sending one
// routing line before its own TLS; the gateway carries the stream over its
// session to that node (ER12, D32):
//
//	worker ──TCP──► gateway entry (SB_CLUSTER_LINK_ENTRY_LISTEN, 7004)
//	       "AEROLVM-LINK/1 call orch-2\n"
//	       TLS ClientHello ...          ─ call stream on orch-2's session ─►
//	       ◄── "OK\n" from orch-2, then its TLS ServerHello ...
//
// The status line the worker reads comes from the orchestrator node itself
// (the gateway splices the raw stream), unless the gateway refuses first,
// for a node it holds no session to. TLS runs worker to orchestrator, so
// the gateway reads nothing and the orchestrator checks the worker's own
// certificate.
//
// "info" asks the gateway for its merged view of the orchestrator nodes and
// the leader, so a worker can pick where to send a call without gossip with
// the cell. It is plain JSON inside the data plane: node ids and roles,
// nothing secret, and every call it leads to is pinned by TLS.

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// LinkEntryInfo asks a gateway's entry for its view of the cell.
const LinkEntryInfo = "info"

// linkGatewayRefused starts every refusal a gateway's entry sends for its
// own state, never for the orchestrator node behind it: it holds no
// session to that node, or no view of the cell (its uplink is cut, say).
// A worker reads it as "try another gateway" (linkEntryDialer.refused);
// an older worker reads it as any other refusal.
const linkGatewayRefused = "gateway: "

const (
	// linkEntryAvoidFor is how long a worker puts a gateway last for calls
	// to a node after that gateway refused one for its own state.
	linkEntryAvoidFor = 5 * time.Second
	// linkEntryStickFor bounds how long a worker goes first to the gateway
	// that last worked, so workers spread over the gateways again after
	// one comes back or a new one starts.
	linkEntryStickFor = 5 * time.Minute
	// linkEntryTries bounds how many gateways one call to one node tries
	// after gateway refusals (Agent.doControlPlaneBytes, info).
	linkEntryTries = 3
)

var linkEntryRefusals = expvar.NewMap("aerolvm_cluster_link_entry_refusals_total")

// errLinkEntryNoView is an entry's answer to "info" that names no
// orchestrator node: an older gateway that lost its uplink sends it
// instead of a refusal.
var errLinkEntryNoView = errors.New("cluster link: the gateway's view names no orchestrator node")

// gatewayRefusal reports whether err is a gateway's refusal for its own
// state (linkGatewayRefused): the call never reached an orchestrator node,
// and another gateway may carry it.
func gatewayRefusal(err error) bool {
	var r *LinkRefusedError
	return errors.As(err, &r) && strings.HasPrefix(r.Reason, linkGatewayRefused)
}

// linkEntryGateway is what the entry needs from the gateway's link end.
type linkEntryGateway interface {
	openRaw(ctx context.Context, serverID, kind, arg string) (net.Conn, error)
	currentInfo() LinkInfo
	Linked() []string
}

// openRaw opens a stream to serverID without reading its status line: the
// entry splices it to the worker, who reads the status itself.
func (c *LinkClient) openRaw(ctx context.Context, serverID, kind, arg string) (net.Conn, error) {
	conn, err := c.Open(ctx, serverID, kind, arg)
	if err != nil {
		return nil, err
	}
	return conn.(*linkStreamConn).Conn, nil
}

// LinkEntry is a gateway's entry listener for its data plane's workers.
type LinkEntry struct {
	gw     linkEntryGateway
	logger *slog.Logger
	ctx    context.Context
	cancel context.CancelFunc
	ln     net.Listener
	wg     sync.WaitGroup
}

// NewLinkEntry serves the entry on ln for gw until Close.
func NewLinkEntry(ln net.Listener, gw *LinkClient, logger *slog.Logger) *LinkEntry {
	return newLinkEntry(ln, gw, logger)
}

func newLinkEntry(ln net.Listener, gw linkEntryGateway, logger *slog.Logger) *LinkEntry {
	ctx, cancel := context.WithCancel(context.Background())
	e := &LinkEntry{gw: gw, logger: logger, ctx: ctx, cancel: cancel, ln: ln}
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			e.wg.Add(1)
			go func() {
				defer e.wg.Done()
				e.handle(conn)
			}()
		}
	}()
	return e
}

// Addr is the entry's listen address.
func (e *LinkEntry) Addr() net.Addr { return e.ln.Addr() }

func (e *LinkEntry) refuse(conn net.Conn, reason string, err error) {
	linkEntryRefusals.Add(reason, 1)
	_, _ = io.WriteString(conn, "NO "+linkReason(err)+"\n")
}

func (e *LinkEntry) handle(conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(e.ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetReadDeadline(time.Now().Add(linkHeaderTimeout))
	line, err := readLinkLine(conn)
	if err != nil {
		linkEntryRefusals.Add("header", 1)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	h, err := parseLinkHeader(line)
	if err != nil {
		e.refuse(conn, "header", err)
		return
	}
	switch h.kind {
	case LinkEntryInfo:
		// A gateway with no session has no current view: its last answers
		// went with its sessions. Nor has one whose syncs have all failed
		// for a while (linkInfoMaxAge): its answers are old. Refusing sends
		// the worker to a gateway that has one, instead of leaving it with
		// nothing to call or an old view. With none, the worker keeps its
		// last good view (agentLink.refreshInfo).
		if len(e.gw.Linked()) == 0 {
			e.refuse(conn, "no_view", fmt.Errorf("%sholds no session to the orchestrator", linkGatewayRefused))
			return
		}
		info := e.gw.currentInfo()
		if len(info.Servers) == 0 {
			e.refuse(conn, "no_view", fmt.Errorf("%shas no current answer from the orchestrator", linkGatewayRefused))
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(linkSyncTimeout))
		if _, err := io.WriteString(conn, "OK\n"); err != nil {
			return
		}
		_ = writeLinkJSON(conn, info)
	case LinkStreamCall:
		if h.arg == "" {
			e.refuse(conn, "header", errors.New("call names no orchestrator node"))
			return
		}
		ctx, cancel := context.WithTimeout(e.ctx, linkHeaderTimeout)
		up, err := e.gw.openRaw(ctx, h.arg, LinkStreamCall, "")
		cancel()
		if err != nil {
			e.refuse(conn, "not_linked", fmt.Errorf("%s%w", linkGatewayRefused, err))
			return
		}
		linkSplice(conn, up)
	default:
		e.refuse(conn, "kind", fmt.Errorf("unknown entry kind %s", h.kind))
	}
}

// Close stops the entry and ends its connections.
func (e *LinkEntry) Close() error {
	e.cancel()
	err := e.ln.Close()
	e.wg.Wait()
	return err
}

// linkEntryDialer is a worker's way to the cell: through a gateway's entry.
type linkEntryDialer struct {
	// entries lists the live gateways' entry addresses (host:port).
	entries func() []string
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	shuffle func([]string)
	now     func() time.Time

	mu sync.Mutex
	// last is the entry that worked last, tried first until lastAt is
	// linkEntryStickFor old. lastAt is when the dialer moved to last, not
	// its last success: a worker sticks to a gateway for a while, then
	// spreads again, so workers even out over the gateways (BYOC M1
	// review r2, core N4).
	last   string
	lastAt time.Time
	// avoid is each entry that refused a target (a node id, or "" for
	// info) for its own state, until when it goes last for that target.
	avoid map[linkEntryTarget]time.Time
}

type linkEntryTarget struct{ entry, target string }

func newLinkEntryDialer(entries func() []string) *linkEntryDialer {
	return &linkEntryDialer{
		entries: entries,
		dial:    newInternalDialer().DialContext,
		shuffle: func(s []string) { rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] }) },
		now:     time.Now,
	}
}

// order is the entries to try for target: the last one that worked, then
// the rest in random order, so a worker spreads over the gateways until
// one works and then sticks to it for a while. An entry that refused
// target lately goes last, tried only when every other one failed.
func (d *linkEntryDialer) order(target string) []string {
	all := slices.Clone(d.entries())
	d.shuffle(all)
	now := d.now()
	d.mu.Lock()
	last := d.last
	if now.Sub(d.lastAt) > linkEntryStickFor {
		last = ""
	}
	avoided := map[string]bool{}
	for _, addr := range all {
		if until, ok := d.avoid[linkEntryTarget{addr, target}]; ok && now.Before(until) {
			avoided[addr] = true
		}
	}
	d.mu.Unlock()
	if i := slices.Index(all, last); i > 0 {
		all[0], all[i] = all[i], all[0]
	}
	slices.SortStableFunc(all, func(a, b string) int {
		switch {
		case avoided[a] == avoided[b]:
			return 0
		case avoided[a]:
			return 1
		default:
			return -1
		}
	})
	return all
}

// refused records that entry refused target for its own state: it is no
// longer the one to stick to, and goes last for target for a while.
func (d *linkEntryDialer) refused(entry, target string) {
	now := d.now()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.last == entry {
		d.last = ""
	}
	if d.avoid == nil {
		d.avoid = map[linkEntryTarget]time.Time{}
	}
	for k, until := range d.avoid {
		if !now.Before(until) {
			delete(d.avoid, k)
		}
	}
	d.avoid[linkEntryTarget{entry, target}] = now.Add(linkEntryAvoidFor)
}

// open connects to an entry and sends the header. It moves to the next
// gateway only when the TCP connect fails: once the header is sent the
// stream belongs to that gateway, and its status comes on the first Read.
// A gateway's refusal for its own state is recorded there (refused), so
// the caller's next try for the same target goes to another gateway.
// entry is the gateway's entry address the stream went to.
func (d *linkEntryDialer) open(ctx context.Context, kind, arg string) (conn net.Conn, entry string, err error) {
	header, err := formatLinkHeader(kind, arg)
	if err != nil {
		return nil, "", err
	}
	entries := d.order(arg)
	if len(entries) == 0 {
		return nil, "", fmt.Errorf("%w: no live gateway to carry the call", ErrLinkNotLinked)
	}
	var errs []error
	for _, addr := range entries {
		conn, err := d.dial(ctx, "tcp", addr)
		if err != nil {
			errs = append(errs, err)
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(deadline)
		}
		if _, err := io.WriteString(conn, header); err != nil {
			_ = conn.Close()
			errs = append(errs, err)
			continue
		}
		_ = conn.SetWriteDeadline(time.Time{})
		d.mu.Lock()
		if d.last != addr {
			d.last, d.lastAt = addr, d.now()
		}
		d.mu.Unlock()
		return &linkStreamConn{Conn: conn, onRefused: func(r *LinkRefusedError) {
			if strings.HasPrefix(r.Reason, linkGatewayRefused) {
				d.refused(addr, arg)
			}
		}}, addr, nil
	}
	// Keep the dial error's type: callers treat a failed connect as a
	// call that never left this node (neverReachedPeer).
	return nil, "", errors.Join(errs...)
}

// dialServer opens a call to the orchestrator node serverID.
func (d *linkEntryDialer) dialServer(ctx context.Context, serverID string) (net.Conn, error) {
	conn, _, err := d.open(ctx, LinkStreamCall, serverID)
	return conn, err
}

// info asks an entry for the gateway's view of the cell. A gateway that
// refuses for its own state, or answers with no orchestrator node (an
// older gateway with its uplink cut), is put last and the next one asked:
// a worker must not take an empty view while another gateway has one.
func (d *linkEntryDialer) info(ctx context.Context) (LinkInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, linkSyncTimeout)
	defer cancel()
	var err error
	for range linkEntryTries {
		var info LinkInfo
		info, err = d.infoOnce(ctx)
		if err == nil || (!gatewayRefusal(err) && !errors.Is(err, errLinkEntryNoView)) {
			return info, err
		}
	}
	return LinkInfo{}, err
}

func (d *linkEntryDialer) infoOnce(ctx context.Context) (LinkInfo, error) {
	conn, entry, err := d.open(ctx, LinkEntryInfo, "")
	if err != nil {
		return LinkInfo{}, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	info, err := readEntryInfo(conn)
	if err != nil {
		return LinkInfo{}, err
	}
	if len(info.Servers) == 0 {
		d.refused(entry, "")
		return LinkInfo{}, errLinkEntryNoView
	}
	return info, nil
}

// readEntryInfo reads an entry's "info" answer. It reads it as a session
// answer only to see a cut-off part: an entry's answer is never a sync on
// this node's own session to the leader, so a share in it is dropped (S1,
// not_session), and only the LinkInfo is kept.
func readEntryInfo(r io.Reader) (LinkInfo, error) {
	var ans linkSessionAnswer
	if err := readLinkJSON(r, &ans); err != nil {
		return LinkInfo{}, err
	}
	if ans.Cutoff != nil {
		cutoffShareRefused("not_session")
	}
	return ans.LinkInfo, nil
}

// linkEntryAddr is a gateway's entry address from its internal URL: the
// same host, on the entry port.
func linkEntryAddr(internalURL, port string) (string, bool) {
	if validatePeerInternalURL(internalURL) != nil {
		return "", false
	}
	u, err := url.Parse(strings.TrimSpace(internalURL))
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	return net.JoinHostPort(u.Hostname(), port), true
}
