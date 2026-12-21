package cluster

// The gateway entry (BYOC Phase 1 item 3).
//
// Workers never dial Aerol (ER7). A worker reaches an orchestrator node by
// dialing a gateway's entry listener inside the data plane and sending one
// routing line before its own TLS; the gateway carries the stream over its
// session to that node (ER12, D32):
//
//	worker ──TCP──► gateway entry (7003)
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
// the cell. It is plain JSON inside the data plane: node ids and internal
// URLs, nothing secret, and every call it leads to is pinned by TLS.

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// LinkEntryInfo asks a gateway's entry for its view of the cell.
	LinkEntryInfo = "info"
	// DefaultLinkEntryPort is the gateway entry's default port.
	DefaultLinkEntryPort = "7003"
)

var linkEntryRefusals = expvar.NewMap("aerolvm_cluster_link_entry_refusals_total")

// linkEntryGateway is what the entry needs from the gateway's link end.
type linkEntryGateway interface {
	openRaw(ctx context.Context, serverID, kind, arg string) (net.Conn, error)
	Info() LinkInfo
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
		_ = conn.SetWriteDeadline(time.Now().Add(linkSyncTimeout))
		if _, err := io.WriteString(conn, "OK\n"); err != nil {
			return
		}
		_ = writeLinkJSON(conn, e.gw.Info())
	case LinkStreamCall:
		if h.arg == "" {
			e.refuse(conn, "header", errors.New("call names no orchestrator node"))
			return
		}
		ctx, cancel := context.WithTimeout(e.ctx, linkHeaderTimeout)
		up, err := e.gw.openRaw(ctx, h.arg, LinkStreamCall, "")
		cancel()
		if err != nil {
			e.refuse(conn, "not_linked", err)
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

	mu   sync.Mutex
	last string // the entry that worked last, tried first
}

func newLinkEntryDialer(entries func() []string) *linkEntryDialer {
	return &linkEntryDialer{
		entries: entries,
		dial:    newInternalDialer().DialContext,
		shuffle: func(s []string) { rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] }) },
	}
}

// order is the entries to try: the last one that worked, then the rest in
// random order, so a worker spreads over the gateways until one works and
// then sticks to it.
func (d *linkEntryDialer) order() []string {
	all := slices.Clone(d.entries())
	d.shuffle(all)
	d.mu.Lock()
	last := d.last
	d.mu.Unlock()
	if i := slices.Index(all, last); i > 0 {
		all[0], all[i] = all[i], all[0]
	}
	return all
}

// open connects to an entry and sends the header. It moves to the next
// gateway only when the TCP connect fails: once the header is sent the
// stream belongs to that gateway, and its status comes on the first Read.
func (d *linkEntryDialer) open(ctx context.Context, kind, arg string) (net.Conn, error) {
	header, err := formatLinkHeader(kind, arg)
	if err != nil {
		return nil, err
	}
	entries := d.order()
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: no live gateway to carry the call", ErrLinkNotLinked)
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
		d.last = addr
		d.mu.Unlock()
		return &linkStreamConn{Conn: conn}, nil
	}
	// Keep the dial error's type: callers treat a failed connect as a
	// call that never left this node (neverReachedPeer).
	return nil, errors.Join(errs...)
}

// dialServer opens a call to the orchestrator node serverID.
func (d *linkEntryDialer) dialServer(ctx context.Context, serverID string) (net.Conn, error) {
	return d.open(ctx, LinkStreamCall, serverID)
}

// info asks an entry for the gateway's view of the cell.
func (d *linkEntryDialer) info(ctx context.Context) (LinkInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, linkSyncTimeout)
	defer cancel()
	conn, err := d.open(ctx, LinkEntryInfo, "")
	if err != nil {
		return LinkInfo{}, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	var info LinkInfo
	if err := readLinkJSON(conn, &info); err != nil {
		return LinkInfo{}, err
	}
	return info, nil
}

// linkEntryAddr is a gateway's entry address from its internal URL: the
// same host, on the entry port.
func linkEntryAddr(internalURL, port string) (string, bool) {
	if validatePeerInternalURL(internalURL) != nil {
		return "", false
	}
	host := strings.TrimPrefix(strings.TrimSpace(internalURL), "https://")
	host = strings.TrimSuffix(host, "/")
	h, _, err := net.SplitHostPort(host)
	if err != nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	if h == "" {
		return "", false
	}
	return net.JoinHostPort(h, port), true
}
