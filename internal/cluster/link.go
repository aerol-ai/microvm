package cluster

// The link (BYOC, plans/managed-sandbox-plane.md Phase 1 item 1).
//
// In a BYOC data plane Aerol hosts the orchestrator, and the customer's
// network lets the data plane out on TCP 443 only. So the orchestrator can
// no longer dial its nodes. Each gateway dials each orchestrator node once
// and keeps one multiplexed session open over mTLS (yamux, ER6 item 10).
// Either end opens streams on it:
//
//	gateway ──TLS (node cert, role ingress)──► orchestrator node
//	        ◄── stream "relay <worker id>"   orchestrator reaches a worker
//	        ──► stream "call"                 a node reaches the orchestrator
//
// One endpoint may front every orchestrator node of a cell (a load
// balancer), and a TLS passthrough router may front the endpoints of many
// cells: a dial to a host name sends that name as SNI, and still checks
// the node as clusterServerName (EndpointSNI). A dial to an IP sends the
// cluster name, so a router can pick no cell for it. A dial through an
// endpoint lands on any node of the cell, so after the first answer
// names the cell's nodes, each dial aims at a node this gateway holds
// no session to: it names the node in ALPN, and a node refuses a dial
// aimed at another at the ClientHello, before it would replace that
// gateway's session. A missed dial is retried at once (linkAimSpread).
// The gateway runs a dial loop per endpoint, plus a cover loop for each
// node beyond the number of endpoints, so it holds one session to each
// node.
//
// Workers never dial Aerol and need no route to it (ER7). The orchestrator
// checks the gateway's node:<id> and role SANs when the session opens. The
// calls inside each stream still run node-pinned mTLS end to end, so a
// gateway carries bytes it cannot read and cannot pose as another node.
//
// Each stream starts with one header line from its opener and one status
// line from the acceptor:
//
//	opener   → "AEROLVM-LINK/1 <kind> <arg>\n"  then its own bytes at once
//	acceptor → "OK\n" or "NO <reason>\n"        then its own bytes
//
// The opener does not wait for the status line before it writes: a TLS
// ClientHello goes out with the header, and the status line is read in
// front of the ServerHello (linkStreamConn). So a stream costs no extra
// round trip over the WAN, and a refusal still reaches the opener as a
// reason instead of a bare EOF.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/yamux"

	"github.com/aerol-ai/microvm/internal/proxydial"
)

const (
	// linkProtocol is the first word of every stream header. A new
	// version gets a new word, so an old peer refuses it by name.
	linkProtocol = "AEROLVM-LINK/1"
	// linkMaxHeaderLine bounds the header and status lines. A node id is
	// at most a few dozen bytes; anything longer is a peer speaking
	// something else.
	linkMaxHeaderLine = 512
	// linkHeaderTimeout bounds how long an accepted stream may take to
	// send its header. A slow header holds a stream slot, nothing else.
	linkHeaderTimeout = 10 * time.Second
	// linkMaxRefusing bounds the busy refusals one session waits on at
	// once (linkStreamServer.serve).
	linkMaxRefusing = 64

	// linkKeepAliveInterval: the orchestrator pings each session every
	// second (Phase 1 item 1), so a dead gateway is seen within about
	// linkKeepAliveInterval + linkWriteTimeout, well inside the 15 s
	// capacity lease (capacity_lease.go).
	linkKeepAliveInterval = time.Second
	linkWriteTimeout      = 5 * time.Second
	// linkStreamOpenTimeout: yamux closes the whole session when an
	// opened stream is not acknowledged in time. A live peer acknowledges
	// in one round trip; 30 s only ends a session that has stopped.
	linkStreamOpenTimeout  = 30 * time.Second
	linkStreamCloseTimeout = time.Minute

	// DefaultLinkMaxStreams bounds the streams one session may hold open
	// at once on the accepting side. A gateway at its share of a 500
	// worker cell holds 40 to 170 requests at once to each server
	// (internal_transport.go); 4,096 leaves room for exec and log streams.
	DefaultLinkMaxStreams = 4096

	// Redial (ER6 item 2): full jitter, 1 s base, 60 s cap. After a drop
	// the first redial is spread over 0-3 s, so a cell-wide drop does not
	// bring every gateway back in the same instant (ER19).
	linkRedialBase        = time.Second
	linkRedialCap         = 60 * time.Second
	linkFirstRedialSpread = 3 * time.Second
	// linkStableSession: a session that lived this long resets the
	// backoff. One that drops sooner keeps growing it, so a flapping
	// endpoint is not redialed in a tight loop.
	linkStableSession = 10 * time.Second

	// Aimed dials. A dial through a shared endpoint that reached another
	// node than the one it aimed at is tried again after up to
	// linkAimSpread, linkAimQuickTries times in a row, before the backoff
	// above takes over: a load balancer spreads new connections, so a miss
	// is the expected case, while a sticky one must not be hammered.
	linkAimALPNPrefix = "aerolvm-link/aim="
	linkAimSpread     = 250 * time.Millisecond
	linkAimQuickTries = 8

	// Lanes. A gateway holds up to a node's lane count of sessions to it,
	// each its own TCP flow (linkRegistry). The node names its count in
	// its sync answer, and a gateway dials lane 1 and up only after that
	// node's own answer did: a node that does not know lanes would take a
	// second session as the gateway's redial and close its first. A dial
	// names its lane in ALPN next to its aim; the node refuses a lane past
	// its count at the ClientHello and echoes an accepted one, so the
	// gateway drops a lane session no node confirmed.
	linkLaneALPNPrefix = "aerolvm-link/lane="
	// DefaultLinkLanes: four sessions carried about 1,000 two-KB calls a
	// second at 40 ms and 1 % loss in the BYOC spike, one about 210
	// (temp-benchmark/byoc-spike; plans/managed-sandbox-plane.md Phase 1
	// item 0, the create-load rule).
	DefaultLinkLanes = 4
	// MaxLinkLanes bounds a node's lane count, on both ends.
	MaxLinkLanes = 16
	// linkIdleRecheck is how often a loop with no node to aim at looks
	// again.
	linkIdleRecheck = time.Second
)

// Link stream kinds.
const (
	// LinkStreamRelay is opened by an orchestrator node on a gateway's
	// session; its argument is the worker node id to reach (Phase 1 item 2).
	LinkStreamRelay = "relay"
	// LinkStreamCall is opened by a gateway on an orchestrator node's
	// session to reach that node's internal API (Phase 1 item 3).
	LinkStreamCall = "call"
)

var (
	linkSessionsOpen    = expvar.NewInt("aerolvm_cluster_link_sessions_open")
	linkSessionsTotal   = expvar.NewInt("aerolvm_cluster_link_sessions_total")
	linkSessionRefusals = expvar.NewMap("aerolvm_cluster_link_session_refusals_total")
	linkStreamRefusals  = expvar.NewMap("aerolvm_cluster_link_stream_refusals_total")
	linkStreamsOpened   = expvar.NewInt("aerolvm_cluster_link_streams_opened_total")
	linkRedials         = expvar.NewInt("aerolvm_cluster_link_redials_total")
	// linkAimMisses counts aimed dials that reached another node and were
	// refused. It stays above zero when each endpoint names one node (an
	// endpoint loop aims at whichever node still needs a session, which is
	// often another endpoint's), so alert on misses together with fewer
	// open sessions than the cell has nodes
	// (aerolvm_cluster_link_sessions_open), not on the rate alone. Both at
	// once mean the endpoint sticks to one node.
	linkAimMisses = expvar.NewInt("aerolvm_cluster_link_aim_misses_total")
	// linkLanesUnconfirmed counts lane sessions a gateway dropped because
	// the node did not echo the lane: a node that does not know lanes, met
	// once after an answer said it did (a rollback). It ends that node's
	// lanes until its next answer.
	linkLanesUnconfirmed = expvar.NewInt("aerolvm_cluster_link_lanes_unconfirmed_total")
	// linkServersUnlinked is, on a gateway, how many orchestrator nodes
	// its view names that it holds no session to: workers' calls to those
	// nodes go to another gateway. Above 0 for long means this gateway
	// cannot reach part of the cell. A gateway that lost every session
	// shows 0 here and 0 in aerolvm_cluster_link_sessions_open.
	linkServersUnlinked = expvar.NewInt("aerolvm_cluster_link_servers_unlinked")
	// The orchestrator file reload (link_reload.go): files taken, files
	// refused (each bad file once), and 1 while the file on disk is
	// refused and an older one is in use. Alert on the gauge.
	linkOrchestratorFileReloads  = expvar.NewInt("aerolvm_cluster_link_orchestrator_file_reloads_total")
	linkOrchestratorFileRejected = expvar.NewInt("aerolvm_cluster_link_orchestrator_file_rejected_total")
	linkOrchestratorFileBad      = expvar.NewInt("aerolvm_cluster_link_orchestrator_file_bad")
)

// ErrLinkNotLinked is returned when no session to the node is open.
var ErrLinkNotLinked = errors.New("cluster link: node is not linked")

// errLinkAimMissed is an aimed dial that did not reach its node.
var errLinkAimMissed = errors.New("cluster link: the dial reached another orchestrator node")

// errLinkLaneRefused is a dial for a lane the node does not take.
var errLinkLaneRefused = errors.New("cluster link: lane refused")

// errLinkLaneUnconfirmed is a lane dial the node did not echo.
var errLinkLaneUnconfirmed = errors.New("cluster link: the orchestrator node did not confirm the lane")

// linkAimALPN is the ALPN value that aims a dial at nodeID, "" when the id
// is too long for one (255 bytes): that dial goes unaimed.
func linkAimALPN(nodeID string) string {
	v := linkAimALPNPrefix + hex.EncodeToString([]byte(nodeID))
	if nodeID == "" || len(v) > 255 {
		return ""
	}
	return v
}

// linkAimOf is the node a ClientHello's ALPN values aim at. ok is false
// for an unaimed dial; a malformed aim comes back as "", which names no
// node and is refused.
func linkAimOf(protos []string) (nodeID string, ok bool) {
	for _, p := range protos {
		if h, found := strings.CutPrefix(p, linkAimALPNPrefix); found {
			b, err := hex.DecodeString(h)
			if err != nil {
				return "", true
			}
			return string(b), true
		}
	}
	return "", false
}

// linkLaneALPN is the ALPN value that asks for lane (1 and up; lane 0
// sends none, as before lanes).
func linkLaneALPN(lane int) string {
	return linkLaneALPNPrefix + strconv.Itoa(lane)
}

// linkLaneOf is the lane a ClientHello's ALPN values ask for: 0 when none
// does, and ok false for a malformed one, which is refused.
func linkLaneOf(protos []string) (lane int, ok bool) {
	for _, p := range protos {
		if v, found := strings.CutPrefix(p, linkLaneALPNPrefix); found {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n >= MaxLinkLanes || strconv.Itoa(n) != v {
				return 0, false
			}
			return n, true
		}
	}
	return 0, true
}

// LinkRefusedError is what the opener of a stream sees when the other end
// refused it. Reason is the acceptor's one-line reason.
type LinkRefusedError struct{ Reason string }

func (e *LinkRefusedError) Error() string {
	return "cluster link: stream refused: " + e.Reason
}

// LinkStreamHandler takes one inbound stream of its kind from peerID. It
// returns an error to refuse the stream (the opener gets the error's text
// as the reason), or a function that owns the stream until it returns. The
// stream is closed after serve returns.
type LinkStreamHandler func(ctx context.Context, peerID, arg string) (serve func(net.Conn), err error)

// linkHeader is one parsed stream header.
type linkHeader struct {
	kind string
	arg  string
}

func validLinkToken(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

func formatLinkHeader(kind, arg string) (string, error) {
	if !validLinkToken(kind) {
		return "", fmt.Errorf("cluster link: bad stream kind %q", kind)
	}
	if arg == "" {
		return linkProtocol + " " + kind + "\n", nil
	}
	if !validLinkToken(arg) {
		return "", fmt.Errorf("cluster link: bad stream argument %q", arg)
	}
	return linkProtocol + " " + kind + " " + arg + "\n", nil
}

// readLinkLine reads one '\n'-terminated line of at most linkMaxHeaderLine
// bytes, byte by byte, so nothing after the line is consumed: the bytes
// that follow belong to the stream's payload.
func readLinkLine(r io.Reader) (string, error) {
	var buf [linkMaxHeaderLine]byte
	var one [1]byte
	n := 0
	for {
		if _, err := io.ReadFull(r, one[:]); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				err = io.EOF
			}
			return "", err
		}
		if one[0] == '\n' {
			return string(buf[:n]), nil
		}
		if n == len(buf) {
			return "", errors.New("cluster link: header line too long")
		}
		buf[n] = one[0]
		n++
	}
}

func parseLinkHeader(line string) (linkHeader, error) {
	fields := strings.Split(line, " ")
	if len(fields) < 2 || len(fields) > 3 || fields[0] != linkProtocol {
		return linkHeader{}, errors.New("cluster link: bad stream header")
	}
	h := linkHeader{kind: fields[1]}
	if len(fields) == 3 {
		h.arg = fields[2]
		if !validLinkToken(h.arg) {
			return linkHeader{}, errors.New("cluster link: bad stream argument")
		}
	}
	if !validLinkToken(h.kind) {
		return linkHeader{}, errors.New("cluster link: bad stream kind")
	}
	return h, nil
}

// linkReason makes an error's text safe for one status line.
func linkReason(err error) string {
	if err == nil {
		return "refused"
	}
	s := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	if len(s) > linkMaxHeaderLine-4 {
		s = s[:linkMaxHeaderLine-4]
	}
	if s == "" {
		s = "refused"
	}
	return s
}

// linkDeadlineConn is a yamux stream that reports a passed deadline the
// way a TCP conn does: os.ErrDeadlineExceeded, a timeout that is also
// temporary. yamux's own ErrTimeout is not temporary, and crypto/tls keeps
// any read error that is not as the connection's error for good. So with
// yamux's error, http.Server's habit of ending its background read with a
// deadline in the past (connReader.abortPendingRead) killed every TLS
// connection over the link after its first request: every call paid a new
// stream and a new mTLS handshake, and a POST sent on a connection the
// server was closing lost its answer (the BYOC lab: about one create in
// five failed with "may have run, and its answer was lost: EOF").
type linkDeadlineConn struct{ net.Conn }

func (c linkDeadlineConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	return n, linkDeadlineError(err)
}

func (c linkDeadlineConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	return n, linkDeadlineError(err)
}

func linkDeadlineError(err error) error {
	if err == yamux.ErrTimeout {
		return os.ErrDeadlineExceeded
	}
	return err
}

// linkStreamConn is the opener's side of a stream. Its first Read takes the
// acceptor's status line off the stream before any payload, so a refusal
// comes back as a LinkRefusedError.
type linkStreamConn struct {
	net.Conn
	statusOnce sync.Once
	statusErr  error
	// onRefused, when set, hears a refusal as it is read: a worker's entry
	// dialer learns which gateway refused (linkEntryDialer.open).
	onRefused func(*LinkRefusedError)
}

func (c *linkStreamConn) Read(p []byte) (int, error) {
	c.statusOnce.Do(c.readStatus)
	if c.statusErr != nil {
		return 0, c.statusErr
	}
	return c.Conn.Read(p)
}

func (c *linkStreamConn) readStatus() {
	line, err := readLinkLine(c.Conn)
	switch {
	case err != nil:
		c.statusErr = &linkStatusError{err: err}
	case line == "OK":
	case strings.HasPrefix(line, "NO "):
		refused := &LinkRefusedError{Reason: strings.TrimPrefix(line, "NO ")}
		c.statusErr = refused
		if c.onRefused != nil {
			c.onRefused(refused)
		}
	default:
		c.statusErr = errors.New("cluster link: bad stream status")
	}
}

// linkStatusError is a stream whose status line never came: the far end
// (or a gateway between) closed it, or the read timed out. Every call on a
// link stream runs TLS inside it (link URLs are https, and the internal
// listener is mTLS only), and the handshake reads the status line before
// it ends, so no request byte has gone: neverReachedPeer counts it. An
// acceptor past its refusal bound closes a busy stream with no reason
// (linkMaxRefusing), so this is how a busy node answers then (BYOC M1
// review r2, core P3 2).
type linkStatusError struct{ err error }

func (e *linkStatusError) Error() string { return "cluster link: read stream status: " + e.err.Error() }
func (e *linkStatusError) Unwrap() error { return e.err }

// confirm waits for the status line now, before any payload is written. A
// caller that can try elsewhere on a refusal uses it; it costs the round
// trip a TCP connect would have cost.
func (c *linkStreamConn) confirm(ctx context.Context) error {
	deadline := time.Now().Add(linkHeaderTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.Conn.SetReadDeadline(deadline)
	c.statusOnce.Do(c.readStatus)
	_ = c.Conn.SetReadDeadline(time.Time{})
	return c.statusErr
}

// linkSession is one open session to a peer, on either end.
type linkSession struct {
	peerID string
	// lane is which of the peer's sessions this is (linkRegistry): 0 for
	// the first, the one the gateway syncs on.
	lane    int
	mux     *yamux.Session
	started time.Time
	// endpoint is the address the gateway dialed ("" on the
	// orchestrator's end).
	endpoint string
	// leaf is the certificate the gateway presented (nil on the
	// gateway's end): Authorize runs on it again (LinkServer.recheck).
	leaf *x509.Certificate
	// ownKey is the key hash of the certificate this gateway presented
	// ("" on the orchestrator's end): the lane moves once the gateway's
	// key is another (link_rekey.go).
	ownKey string
	// rtt is the last keepalive round trip in nanoseconds, 0 before the
	// first (the gateway's end only, link_rtt.go).
	rtt atomic.Int64
}

// open starts a stream of kind with arg. It does not wait for the
// acceptor: the returned conn reports a refusal on its first Read.
func (s *linkSession) open(ctx context.Context, kind, arg string) (net.Conn, error) {
	header, err := formatLinkHeader(kind, arg)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stream, err := s.mux.OpenStream()
	if err != nil {
		return nil, fmt.Errorf("cluster link: open stream to %s: %w", s.peerID, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetWriteDeadline(deadline)
	}
	if _, err := io.WriteString(stream, header); err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("cluster link: write stream header to %s: %w", s.peerID, err)
	}
	_ = stream.SetWriteDeadline(time.Time{})
	linkStreamsOpened.Add(1)
	return &linkStreamConn{Conn: linkDeadlineConn{stream}}, nil
}

// linkRegistry holds the open sessions by peer node id and lane. A
// gateway holds up to the node's lane count of sessions to it (each its
// own TCP flow, so a lossy WAN does not stall every call behind one
// flow's losses: the BYOC spike measured one session at 40 ms and 1 %
// loss carrying about 210 calls a second, and four about 1,000). A peer
// holds at most one session per lane: a newer one replaces the older,
// which is closed, so a gateway that redials after a half-open drop is
// never routed to the dead session.
type linkRegistry struct {
	mu sync.RWMutex
	// sessions holds each peer's sessions, indexed by lane; nil where a
	// lane is empty. A peer with none is not in the map.
	sessions map[string][]*linkSession
	// turn rotates the lane get looks at first, so idle lanes take turns.
	turn atomic.Uint32
}

func newLinkRegistry() *linkRegistry {
	return &linkRegistry{sessions: map[string][]*linkSession{}}
}

func (r *linkRegistry) put(s *linkSession) {
	r.mu.Lock()
	lanes := r.sessions[s.peerID]
	for len(lanes) <= s.lane {
		lanes = append(lanes, nil)
	}
	old := lanes[s.lane]
	lanes[s.lane] = s
	r.sessions[s.peerID] = lanes
	r.mu.Unlock()
	linkSessionsTotal.Add(1)
	if old == nil {
		linkSessionsOpen.Add(1)
		return
	}
	_ = old.mux.Close()
}

// drop removes s if it is still its lane's session. current reports
// whether it was: a session replaced by a newer one is not the peer
// leaving. gone reports that the peer holds no session at all now.
func (r *linkRegistry) drop(s *linkSession) (current, gone bool) {
	r.mu.Lock()
	lanes := r.sessions[s.peerID]
	current = s.lane < len(lanes) && lanes[s.lane] == s
	if current {
		lanes[s.lane] = nil
		for len(lanes) > 0 && lanes[len(lanes)-1] == nil {
			lanes = lanes[:len(lanes)-1]
		}
		if len(lanes) == 0 {
			delete(r.sessions, s.peerID)
			gone = true
		} else {
			r.sessions[s.peerID] = lanes
		}
	}
	r.mu.Unlock()
	if current {
		linkSessionsOpen.Add(-1)
	}
	return current, gone
}

// get picks one of the peer's open sessions for a new stream: the one
// with the fewest streams open, so a lane that stalls on losses gets
// fewer new ones. Ties go to the lanes in turn. A lane whose peer went
// away holds no streams, so it is the one picked until yamux sees it is
// dead, up to linkKeepAliveInterval + linkWriteTimeout (about 6 s); a
// stream opened there fails and its caller retries.
func (r *linkRegistry) get(peerID string) (*linkSession, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	lanes := r.sessions[peerID]
	if len(lanes) == 0 {
		return nil, false
	}
	start := int(r.turn.Add(1)) % len(lanes)
	var best *linkSession
	bestStreams := 0
	for i := range lanes {
		s := lanes[(start+i)%len(lanes)]
		if s == nil || s.mux.IsClosed() {
			continue
		}
		if n := s.mux.NumStreams(); best == nil || n < bestStreams {
			best, bestStreams = s, n
		}
	}
	return best, best != nil
}

// has reports whether the peer holds an open session on lane.
func (r *linkRegistry) has(peerID string, lane int) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	lanes := r.sessions[peerID]
	return lane < len(lanes) && lanes[lane] != nil && !lanes[lane].mux.IsClosed()
}

// closeWhere closes every session match picks; each one's loop sees it end.
func (r *linkRegistry) closeWhere(match func(*linkSession) bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, lanes := range r.sessions {
		for _, s := range lanes {
			if s != nil && match(s) {
				_ = s.mux.Close()
			}
		}
	}
}

// leaf is the certificate of peer's newest open session, or nil.
func (r *linkRegistry) leaf(peer string) *x509.Certificate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var newest *linkSession
	for _, s := range r.sessions[peer] {
		if s != nil && s.leaf != nil && !s.mux.IsClosed() && (newest == nil || s.started.After(newest.started)) {
			newest = s
		}
	}
	if newest == nil {
		return nil
	}
	return newest.leaf
}

// open lists every open session with the certificate it was opened with
// (the orchestrator's end).
func (r *linkRegistry) open() []*linkSession {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*linkSession
	for _, lanes := range r.sessions {
		for _, s := range lanes {
			if s != nil && s.leaf != nil && !s.mux.IsClosed() {
				out = append(out, s)
			}
		}
	}
	return out
}

// peers lists the peers that hold at least one open session.
func (r *linkRegistry) peers() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.sessions))
	for id, lanes := range r.sessions {
		for _, s := range lanes {
			if s != nil && !s.mux.IsClosed() {
				out = append(out, id)
				break
			}
		}
	}
	return out
}

func (r *linkRegistry) closeAll() {
	r.mu.Lock()
	all := r.sessions
	r.sessions = map[string][]*linkSession{}
	r.mu.Unlock()
	for _, lanes := range all {
		for _, s := range lanes {
			if s != nil {
				_ = s.mux.Close()
				linkSessionsOpen.Add(-1)
			}
		}
	}
}

// linkMuxConfig is the yamux configuration for both ends.
func linkMuxConfig(logger *slog.Logger) *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = linkKeepAliveInterval
	cfg.ConnectionWriteTimeout = linkWriteTimeout
	cfg.StreamOpenTimeout = linkStreamOpenTimeout
	cfg.StreamCloseTimeout = linkStreamCloseTimeout
	if logger != nil {
		cfg.LogOutput = nil
		cfg.Logger = slog.NewLogLogger(logger.Handler(), slog.LevelDebug)
	} else {
		cfg.LogOutput = io.Discard
	}
	return cfg
}

// linkStreamServer dispatches the streams a peer opens to the handler for
// each kind, holding at most maxStreams at once.
type linkStreamServer struct {
	handlers   map[string]LinkStreamHandler
	maxStreams int
	logger     *slog.Logger
}

func (d *linkStreamServer) serve(ctx context.Context, s *linkSession) {
	// Ending the context ends the session, so a session registered in
	// the moment a Close ran cannot outlive it.
	stop := context.AfterFunc(ctx, func() { _ = s.mux.Close() })
	defer stop()
	slots := make(chan struct{}, d.maxStreams)
	refusing := make(chan struct{}, linkMaxRefusing)
	for {
		stream, err := s.mux.AcceptStream()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
		default:
			linkStreamRefusals.Add("busy", 1)
			// Saying why waits up to linkHeaderTimeout for the header, so
			// only linkMaxRefusing streams wait at once; past that a stream
			// is closed with no reason. A peer that kept opening streams
			// grew one goroutine per stream before (BYOC M1 review, core
			// P3 8).
			select {
			case refusing <- struct{}{}:
				go func() {
					defer func() { <-refusing }()
					refuseLinkStream(stream, "busy: too many streams")
				}()
			default:
				_ = stream.Close()
			}
			continue
		}
		go func() {
			defer func() { <-slots }()
			d.handle(ctx, s.peerID, linkDeadlineConn{stream})
		}()
	}
}

func refuseLinkStream(stream net.Conn, reason string) {
	_ = stream.SetDeadline(time.Now().Add(linkHeaderTimeout))
	_, _ = readLinkLine(stream)
	_, _ = io.WriteString(stream, "NO "+reason+"\n")
	_ = stream.Close()
}

func (d *linkStreamServer) handle(ctx context.Context, peerID string, stream net.Conn) {
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(linkHeaderTimeout))
	line, err := readLinkLine(stream)
	if err != nil {
		linkStreamRefusals.Add("header", 1)
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	h, err := parseLinkHeader(line)
	if err != nil {
		linkStreamRefusals.Add("header", 1)
		_, _ = io.WriteString(stream, "NO "+linkReason(err)+"\n")
		return
	}
	handler := d.handlers[h.kind]
	if handler == nil {
		linkStreamRefusals.Add("kind", 1)
		_, _ = io.WriteString(stream, "NO unknown stream kind "+h.kind+"\n")
		return
	}
	serve, err := handler(ctx, peerID, h.arg)
	if err != nil {
		linkStreamRefusals.Add(h.kind, 1)
		if d.logger != nil {
			d.logger.Warn("cluster link: stream refused", "peer", peerID, "kind", h.kind, "arg", h.arg, "error", err)
		}
		_, _ = io.WriteString(stream, "NO "+linkReason(err)+"\n")
		return
	}
	if _, err := io.WriteString(stream, "OK\n"); err != nil {
		// serve owns what the handler opened (a relay's dialed conn): on a
		// closed stream it ends at once and lets go of it, where a bare
		// return leaked it.
		_ = stream.Close()
	}
	serve(stream)
}

// LinkServerConfig configures the orchestrator end of the link.
type LinkServerConfig struct {
	// TLS is this orchestrator node's cluster TLS material. Required.
	TLS *ClusterTLS
	// Authorize refuses a gateway after its certificate checked out: the
	// deny list and the admitted-key check (internal_server.go). nil
	// accepts every gateway with a valid certificate.
	Authorize func(nodeID string, leaf *x509.Certificate) error
	// Handlers serve the streams gateways open, by kind.
	Handlers map[string]LinkStreamHandler
	// MaxStreams bounds the streams one session holds at once;
	// 0 means DefaultLinkMaxStreams.
	MaxStreams int
	// Lanes is how many sessions one gateway may hold to this node, named
	// in the sync answer (LinkInfo.Lanes). 0 means DefaultLinkLanes; 1
	// is one session per gateway, as before lanes.
	Lanes int
	// OnLink runs when a gateway opens a session, after it is registered
	// and before any of its streams is served.
	OnLink func(gatewayID string, lane int)
	// OnUnlink runs when a gateway's last session ends and no newer
	// session replaced it: its cached clients and reports go with it.
	OnUnlink func(gatewayID string)
	Logger   *slog.Logger
}

// LinkServer is the orchestrator end: it accepts gateway sessions and
// opens streams on them.
type LinkServer struct {
	cfg      LinkServerConfig
	reg      *linkRegistry
	streams  *linkStreamServer
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	listener net.Listener
	wg       sync.WaitGroup
	// sweepOnce starts the sweep with the first Serve.
	sweepOnce sync.Once
}

// NewLinkServer builds the orchestrator end. Serve starts it.
func NewLinkServer(cfg LinkServerConfig) (*LinkServer, error) {
	if cfg.TLS == nil {
		return nil, errors.New("cluster link: TLS material required")
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = DefaultLinkMaxStreams
	}
	if cfg.Lanes <= 0 {
		cfg.Lanes = DefaultLinkLanes
	}
	if cfg.Lanes > MaxLinkLanes {
		return nil, fmt.Errorf("cluster link: %d lanes, at most %d", cfg.Lanes, MaxLinkLanes)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &LinkServer{
		cfg:    cfg,
		reg:    newLinkRegistry(),
		ctx:    ctx,
		cancel: cancel,
	}
	handlers := cfg.Handlers
	if sync, ok := handlers[LinkStreamSync]; ok && cfg.Authorize != nil {
		handlers = maps.Clone(handlers)
		handlers[LinkStreamSync] = s.recheck(sync)
	}
	s.streams = &linkStreamServer{handlers: handlers, maxStreams: cfg.MaxStreams, logger: cfg.Logger}
	return s, nil
}

// recheck runs Authorize again on each sync, every linkSyncEvery: a
// gateway deleted after it linked (the deny list) or whose key was
// replaced loses every session within one sync, on every orchestrator
// node, and its report is not taken. Authorize ran only when a session
// opened before, so a deleted gateway kept its link, kept reporting, and
// kept carrying relays (BYOC M1 review P2-1). The node that applies the
// delete drops it at once (Cluster.dropLinkPeer).
func (s *LinkServer) recheck(next LinkStreamHandler) LinkStreamHandler {
	return func(ctx context.Context, peerID, arg string) (func(net.Conn), error) {
		if err := s.stillAuthorized(peerID); err != nil {
			return nil, err
		}
		return next(ctx, peerID, arg)
	}
}

// stillAuthorized runs Authorize on the certificate gatewayID's sessions
// presented, and drops every one of them when it fails.
func (s *LinkServer) stillAuthorized(gatewayID string) error {
	if s.cfg.Authorize == nil {
		return nil
	}
	leaf := s.reg.leaf(gatewayID)
	if leaf == nil {
		return nil
	}
	if err := s.cfg.Authorize(gatewayID, leaf); err != nil {
		linkSessionRefusals.Add("revoked", 1)
		if s.cfg.Logger != nil {
			s.cfg.Logger.Warn("cluster link: gateway no longer authorized; ending its sessions", "peer", gatewayID, "error", err)
		}
		s.DropPeer(gatewayID)
		return err
	}
	return nil
}

// sweep runs recheckSessions every period until Close.
func (s *LinkServer) sweep(period time.Duration) {
	t := time.NewTicker(period)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.recheckSessions()
		}
	}
}

// recheckSessions runs Authorize on every open session's own certificate
// and ends each one it refuses. The sync recheck runs only on the syncs a
// gateway sends, on lane 0, and on its newest certificate: a deleted
// gateway whose lane 0 was down kept lanes 1..n, and a session opened
// with a key since replaced stayed up (BYOC M1 review r2, core P3).
// Authorize is a deny-list lookup and a key-hash check, so the cost is
// one of each per session per period.
func (s *LinkServer) recheckSessions() {
	refused := map[string]error{}
	for _, sess := range s.reg.open() {
		if err := s.cfg.Authorize(sess.peerID, sess.leaf); err != nil {
			_ = sess.mux.Close()
			refused[sess.peerID] = err
		}
	}
	for peer, err := range refused {
		linkSessionRefusals.Add("revoked", 1)
		if s.cfg.Logger != nil {
			s.cfg.Logger.Warn("cluster link: gateway no longer authorized; ended its sessions", "peer", peer, "error", err)
		}
	}
}

// DropPeer ends every session gatewayID holds to this node. Its redial is
// refused while Authorize refuses it.
func (s *LinkServer) DropPeer(gatewayID string) {
	s.reg.closeWhere(func(sess *linkSession) bool { return sess.peerID == gatewayID })
}

// Listen binds addr and serves gateway sessions on it until Close.
func (s *LinkServer) Listen(addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cluster link: listen on %q: %w", addr, err)
	}
	s.Serve(ln)
	return ln.Addr(), nil
}

// Serve accepts gateway sessions on ln (plain TCP; the link runs its own
// TLS) until Close.
func (s *LinkServer) Serve(ln net.Listener) {
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	if s.cfg.Authorize != nil {
		s.sweepOnce.Do(func() {
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.sweep(linkSyncEvery)
			}()
		})
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.accept(conn)
			}()
		}
	}()
}

// accept runs the TLS handshake and the session checks for one gateway
// connection, then serves the session until it ends.
func (s *LinkServer) accept(raw net.Conn) {
	_ = raw.SetDeadline(time.Now().Add(internalTLSHandshakeTimeout))
	lane := 0
	// Tracked by the role pins (ca_pins.go): a pins change that refuses
	// the gateway closes the session.
	conn := s.cfg.TLS.serverConn(raw, s.tlsConfig(&lane))
	if err := conn.HandshakeContext(s.ctx); err != nil {
		if errors.Is(err, errLinkAimMissed) {
			linkSessionRefusals.Add("aimed_elsewhere", 1)
		} else if errors.Is(err, errLinkLaneRefused) {
			linkSessionRefusals.Add("lane", 1)
		} else {
			linkSessionRefusals.Add("handshake", 1)
		}
		_ = conn.Close()
		return
	}
	_ = raw.SetDeadline(time.Time{})
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		linkSessionRefusals.Add("handshake", 1)
		_ = conn.Close()
		return
	}
	leaf := state.PeerCertificates[0]
	peerID := ExtractPeerNodeID(leaf)
	if reason, err := s.checkGateway(peerID, leaf); err != nil {
		linkSessionRefusals.Add(reason, 1)
		if s.cfg.Logger != nil {
			s.cfg.Logger.Warn("cluster link: session refused", "peer", peerID, "reason", reason, "error", err)
		}
		_ = conn.Close()
		return
	}
	mux, err := yamux.Server(conn, linkMuxConfig(s.cfg.Logger))
	if err != nil {
		_ = conn.Close()
		return
	}
	sess := &linkSession{peerID: peerID, lane: lane, mux: mux, started: time.Now(), leaf: leaf}
	s.reg.put(sess)
	if s.cfg.OnLink != nil {
		s.cfg.OnLink(peerID, lane)
	}
	if s.cfg.Logger != nil {
		s.cfg.Logger.Info("cluster link: gateway linked", "peer", peerID, "lane", lane, "remote", raw.RemoteAddr().String())
	}
	s.streams.serve(s.ctx, sess)
	_, gone := s.reg.drop(sess)
	_ = mux.Close()
	if !gone {
		return
	}
	if s.cfg.OnUnlink != nil {
		s.cfg.OnUnlink(peerID)
	}
	if s.cfg.Logger != nil {
		s.cfg.Logger.Info("cluster link: gateway unlinked", "peer", peerID)
	}
}

// tlsConfig is the cluster server config, plus the aim and lane checks at
// the ClientHello: a dial aimed at another node, or for a lane past this
// node's count, is refused there. Neither may get as far as a session: a
// newer session from a gateway replaces its older one on the same lane
// (linkRegistry), so it would cut a session that gateway already holds
// here. An accepted lane is set in *lane and echoed in ALPN, which tells
// the gateway this node knows lanes.
func (s *LinkServer) tlsConfig(lane *int) *tls.Config {
	cfg := s.cfg.TLS.serverConfig()
	self := s.cfg.TLS.nodeID
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if aim, ok := linkAimOf(hello.SupportedProtos); ok && aim != self {
			return nil, fmt.Errorf("%w: aimed at %q, this is %q", errLinkAimMissed, aim, self)
		}
		n, ok := linkLaneOf(hello.SupportedProtos)
		if !ok || n >= s.cfg.Lanes {
			return nil, fmt.Errorf("%w: this node takes %d", errLinkLaneRefused, s.cfg.Lanes)
		}
		if n == 0 {
			return nil, nil
		}
		*lane = n
		echo := s.cfg.TLS.serverConfig()
		echo.NextProtos = []string{linkLaneALPN(n)}
		return echo, nil
	}
	return cfg
}

// Lanes is how many sessions this node takes from each gateway.
func (s *LinkServer) Lanes() int { return s.cfg.Lanes }

// checkGateway refuses anything but a gateway (role ingress) with a node
// id: workers never hold a link (ER7), and a server has no business
// dialing another server's link.
func (s *LinkServer) checkGateway(peerID string, leaf *x509.Certificate) (string, error) {
	if peerID == "" {
		return "identity", errors.New("certificate names no node id")
	}
	if role := ExtractPeerRole(leaf); role != JoinRoleIngress {
		return "role", fmt.Errorf("certificate role %q may not hold a link", role)
	}
	if s.cfg.Authorize != nil {
		if err := s.cfg.Authorize(peerID, leaf); err != nil {
			return "authorize", err
		}
	}
	return "", nil
}

// Open starts a stream of kind to the linked gateway gatewayID.
func (s *LinkServer) Open(ctx context.Context, gatewayID, kind, arg string) (net.Conn, error) {
	sess, ok := s.reg.get(gatewayID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrLinkNotLinked, gatewayID)
	}
	// A gateway deleted since its last sync carries nothing more.
	if err := s.stillAuthorized(gatewayID); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrLinkNotLinked, gatewayID, err)
	}
	return sess.open(ctx, kind, arg)
}

// Linked lists the gateways that hold a session to this node.
func (s *LinkServer) Linked() []string { return s.reg.peers() }

// IsLinked reports whether gatewayID holds a session to this node.
func (s *LinkServer) IsLinked(gatewayID string) bool {
	_, ok := s.reg.get(gatewayID)
	return ok
}

// Close stops accepting, ends every session and waits for them.
func (s *LinkServer) Close() error {
	s.cancel()
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.reg.closeAll()
	s.wg.Wait()
	return err
}

// LinkClientConfig configures the gateway end of the link.
type LinkClientConfig struct {
	// TLS is this gateway's cluster TLS material. Required.
	TLS *ClusterTLS
	// Endpoints are the orchestrator nodes' link addresses (host:port).
	Endpoints []string
	// Handlers serve the streams orchestrator nodes open, by kind.
	Handlers map[string]LinkStreamHandler
	// MaxStreams bounds the streams one session holds at once;
	// 0 means DefaultLinkMaxStreams.
	MaxStreams int
	// Report is what this gateway sends on each sync (link_sync.go): the
	// data-plane members it sees alive. nil sends an empty report.
	Report func() LinkReport
	Logger *slog.Logger

	// cutoff is this gateway's cut-off holder (cutoff_holder.go); nil
	// sends no cut-off part. Only the sync loop hands it an answer (S1).
	cutoff *cutoffHolder

	// Dial opens the TCP connection; nil uses the internal-channel dialer,
	// through the HTTP CONNECT proxy HTTPS_PROXY names for the endpoint
	// (NO_PROXY honored), else straight to it (#2128).
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// sleep and jitter are swapped by tests.
	sleep  func(ctx context.Context, d time.Duration) error
	jitter func(n int64) int64
	// ownKeyCheck, rekeyMoveSpread and rekeyProven pace a lane's move to
	// a new key (link_rekey.go); 0 is the default. Tests shorten them.
	ownKeyCheck     time.Duration
	rekeyMoveSpread time.Duration
	rekeyProven     time.Duration
	// keepAlive is how often a session pings its orchestrator node
	// (link_rtt.go); 0 is linkKeepAliveInterval. Tests shorten it.
	keepAlive time.Duration
}

// LinkClient is the gateway end: it keeps each orchestrator node's lane
// count of sessions to it (one until the node's answer names more),
// through the endpoints it is given, and redials a session when it drops.
//
//	endpoint loops: one per endpoint (SetEndpoints)
//	cover loops:    one per node lane beyond the number of endpoints
//	                (nodes and lanes named by the sync answers), taking
//	                turns on the endpoints
//
// Once an answer has named the nodes, every dial aims at a node lane no
// loop holds or is dialing (aim), every node's lane 0 first. A loop with
// nothing to aim at waits, so it never takes a lane from another loop.
type LinkClient struct {
	cfg     LinkClientConfig
	reg     *linkRegistry
	streams *linkStreamServer
	infos   *linkInfoBook
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	// mu guards everything below, and orders SetEndpoints and the cover
	// loops against Close: a loop is never added once Close has cancelled
	// ctx.
	mu sync.Mutex
	// loops stops each endpoint's dial loop, and with it the session.
	loops map[string]context.CancelFunc
	// eps is the endpoint list in the order given; cover loops take turns
	// on it.
	eps []string
	// coverWant is how many cover loops the cell needs; coverRunning
	// holds the ones running, by index.
	coverWant    int
	coverRunning map[int]bool
	// aiming holds the node lanes a dial in flight aims at.
	aiming map[linkTarget]bool
	// rekeyFirst is the new key a lane was ended to try first
	// (link_rekey.go); the others wait until a session shows the cell
	// takes it.
	rekeyFirst string

	// rttMu orders publishRTT's reads and writes of linkRTT (link_rtt.go).
	rttMu sync.Mutex
}

// linkTarget is one session a gateway keeps: a node and a lane. An empty
// id is an unaimed dial (before any answer named the nodes).
type linkTarget struct {
	id   string
	lane int
}

// NewLinkClient builds the gateway end. Start begins dialing.
func NewLinkClient(cfg LinkClientConfig) (*LinkClient, error) {
	if cfg.TLS == nil {
		return nil, errors.New("cluster link: TLS material required")
	}
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("cluster link: no orchestrator endpoints")
	}
	for _, ep := range cfg.Endpoints {
		if _, _, err := net.SplitHostPort(ep); err != nil {
			return nil, fmt.Errorf("cluster link: endpoint %q: %w", ep, err)
		}
	}
	if cfg.MaxStreams <= 0 {
		cfg.MaxStreams = DefaultLinkMaxStreams
	}
	if cfg.Dial == nil {
		// The link is the one dial out of a customer's network to Aerol's
		// side, and many such networks let it out only through a proxy.
		// The link's mutual TLS runs inside the tunnel, end to end. The
		// cell's own traffic (gossip, Raft, the internal channel, the link
		// entry) keeps its direct dialers.
		cfg.Dial = proxydial.Dialer{Dial: newInternalDialer().DialContext, Proxy: linkProxy}.DialContext
	}
	if cfg.sleep == nil {
		cfg.sleep = sleepCtx
	}
	if cfg.jitter == nil {
		cfg.jitter = rand.Int64N
	}
	if cfg.ownKeyCheck <= 0 {
		cfg.ownKeyCheck = defaultLinkOwnKeyCheck
	}
	if cfg.rekeyMoveSpread <= 0 {
		cfg.rekeyMoveSpread = defaultLinkRekeyMoveSpread
	}
	if cfg.rekeyProven <= 0 {
		cfg.rekeyProven = defaultLinkRekeyProven
	}
	if cfg.keepAlive <= 0 {
		cfg.keepAlive = linkKeepAliveInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &LinkClient{
		cfg:          cfg,
		reg:          newLinkRegistry(),
		streams:      &linkStreamServer{handlers: cfg.Handlers, maxStreams: cfg.MaxStreams, logger: cfg.Logger},
		infos:        newLinkInfoBook(),
		ctx:          ctx,
		cancel:       cancel,
		loops:        map[string]context.CancelFunc{},
		coverRunning: map[int]bool{},
		aiming:       map[linkTarget]bool{},
	}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// linkRedialDelay is the wait before redial number attempt (0-based) after
// a drop: the first is spread over 0-3 s, later ones are full jitter on
// 1 s doubling up to 60 s.
func linkRedialDelay(attempt int, jitter func(int64) int64) time.Duration {
	if attempt <= 0 {
		return time.Duration(jitter(int64(linkFirstRedialSpread)))
	}
	ceiling := linkRedialCap
	if attempt < 7 { // 1 s << 6 = 64 s, past the cap
		ceiling = min(linkRedialBase<<attempt, linkRedialCap)
	}
	return time.Duration(jitter(int64(ceiling)))
}

// Start begins one dial loop per endpoint.
func (c *LinkClient) Start() { c.SetEndpoints(c.cfg.Endpoints) }

// SetEndpoints moves the links to eps without a restart (Phase 2 item 1):
// a dial loop starts for each new endpoint, and a gone endpoint's loop
// stops and ends its session, as does any cover loop's session dialed
// through it. A kept endpoint's session is untouched. The caller checks
// eps (config.ParseOrchestratorFile). After Close it does nothing.
func (c *LinkClient) SetEndpoints(eps []string) (added, removed int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return 0, 0
	}
	want := make(map[string]bool, len(eps))
	c.eps = c.eps[:0]
	for _, ep := range eps {
		if !want[ep] {
			c.eps = append(c.eps, ep)
		}
		want[ep] = true
	}
	for ep, stop := range c.loops {
		if !want[ep] {
			stop()
			delete(c.loops, ep)
			removed++
		}
	}
	if removed > 0 {
		c.reg.closeWhere(func(s *linkSession) bool { return !want[s.endpoint] })
	}
	for _, ep := range c.eps {
		if _, ok := c.loops[ep]; ok {
			continue
		}
		ctx, stop := context.WithCancel(c.ctx)
		c.loops[ep] = stop
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.run(ctx, ep, -1)
		}()
		added++
	}
	c.reconcileCoversLocked()
	return added, removed
}

// reconcileCoversLocked starts the cover loops the cell needs: one per
// node lane the answers name beyond the number of endpoints. A cover loop
// past the count stops once it holds no session (retireCover). Caller
// holds mu.
func (c *LinkClient) reconcileCoversLocked() {
	if c.ctx.Err() != nil {
		return
	}
	targets := 0
	for _, srv := range c.infos.view().Servers {
		targets += c.lanesOf(srv.NodeID)
	}
	c.coverWant = max(0, targets-len(c.eps))
	for i := range c.coverWant {
		if c.coverRunning[i] {
			continue
		}
		c.coverRunning[i] = true
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.run(c.ctx, "", i)
		}()
	}
}

// retireCover reports whether cover loop i is past the count, and if so
// lets it go.
func (c *LinkClient) retireCover(i int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if i < c.coverWant && c.ctx.Err() == nil {
		return false
	}
	delete(c.coverRunning, i)
	return true
}

// sessionEnded drops sess, and the node's answer once the node holds no
// lane. The answer stays while any lane does: it holds the node's lane
// count, and a count that fell while lanes 1 and up were still held could
// retire the loop that would redial lane 0, which is the only lane that
// syncs. A node that comes back without lanes cannot take a lane dial
// meanwhile (dial checks the lane in the handshake).
func (c *LinkClient) sessionEnded(sess *linkSession) {
	if current, gone := c.reg.drop(sess); current && gone {
		c.infos.drop(sess.peerID)
	}
	c.noteUnlinked()
	_ = sess.mux.Close()
	c.publishRTT(sess.peerID)
}

// noteUnlinked sets linkServersUnlinked from the current view and
// sessions.
func (c *LinkClient) noteUnlinked() {
	linked := c.reg.peers()
	n := 0
	for _, s := range c.infos.view().Servers {
		if !slices.Contains(linked, s.NodeID) {
			n++
		}
	}
	linkServersUnlinked.Set(int64(n))
}

// lanesOf is how many sessions to keep to node id: the lane count its own
// latest answer names, 1 without one, and 1 for an id too long to aim at
// (a lane dial is always aimed).
func (c *LinkClient) lanesOf(id string) int {
	if linkAimALPN(id) == "" {
		return 1
	}
	return c.infos.lanes(id)
}

// aim picks the node lane a loop dials next and marks it as aimed at.
// Before any answer has named the nodes, a loop dials unaimed the first
// time and goes back to the node it last held after that, on lane 0 only
// (a loop that held a higher lane waits for an answer). Once they are
// named, it aims at a node lane that no loop holds or is dialing: its own
// last one first, then every node's lane 0, then lane 1, and so on. ok is
// false when there is none, and the loop waits.
func (c *LinkClient) aim(last linkTarget) (target linkTarget, ok bool) {
	servers := c.infos.view().Servers
	if len(servers) == 0 {
		if last.lane > 0 {
			return linkTarget{}, false
		}
		return linkTarget{id: last.id}, true
	}
	ids := make([]string, 0, len(servers))
	lanes := map[string]int{}
	most := 0
	for _, s := range servers {
		ids = append(ids, s.NodeID)
		lanes[s.NodeID] = c.lanesOf(s.NodeID)
		most = max(most, lanes[s.NodeID])
	}
	sort.Strings(ids)
	var order []linkTarget
	if last.id != "" && last.lane < lanes[last.id] {
		order = append(order, last)
	}
	for lane := range most {
		for _, id := range ids {
			if lane < lanes[id] {
				order = append(order, linkTarget{id: id, lane: lane})
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range order {
		if t.id != "" && !c.aiming[t] && !c.reg.has(t.id, t.lane) {
			c.aiming[t] = true
			return t, true
		}
	}
	return linkTarget{}, false
}

// release ends an aim taken by aim.
func (c *LinkClient) release(target linkTarget) {
	if target.id == "" {
		return
	}
	c.mu.Lock()
	delete(c.aiming, target)
	c.mu.Unlock()
}

// endpointAt is the endpoint a cover loop dials on turn n, "" for none.
func (c *LinkClient) endpointAt(n int) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.eps) == 0 {
		return ""
	}
	return c.eps[n%len(c.eps)]
}

// idle waits linkIdleRecheck; false when ctx ended. It is not the redial
// backoff, so it does not go through cfg.sleep.
func (c *LinkClient) idle(ctx context.Context) bool {
	t := time.NewTimer(linkIdleRecheck)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// Endpoints lists the endpoints this client dials.
func (c *LinkClient) Endpoints() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.loops))
	for ep := range c.loops {
		out = append(out, ep)
	}
	sort.Strings(out)
	return out
}

// run is one dial loop, until ctx ends (Close, or SetEndpoints dropping
// the endpoint). An endpoint's loop passes its endpoint and cover -1; a
// cover loop passes "" and its index, takes turns on the endpoints, and
// stops once the cell no longer needs it.
func (c *LinkClient) run(ctx context.Context, endpoint string, cover int) {
	attempt, misses, turn := 0, 0, max(cover, 0)
	var last linkTarget
	for {
		if cover >= 0 && c.retireCover(cover) {
			return
		}
		target, ok := c.aim(last)
		ep := endpoint
		if ok && ep == "" {
			if ep = c.endpointAt(turn); ep == "" {
				c.release(target)
				ok = false
			}
		}
		if !ok {
			if !c.idle(ctx) {
				return
			}
			continue
		}
		sess, err := c.dial(ctx, ep, target)
		c.release(target)
		missed := false
		if err == nil {
			last, misses = linkTarget{id: sess.peerID, lane: sess.lane}, 0
			// Ends sess after a renewal changed this gateway's key, so
			// its lanes do not all end together at the grace's end.
			go c.moveOffOldKey(ctx, sess)
			// Only lane 0 syncs: one report and one answer per node.
			syncDone := make(chan struct{})
			if sess.lane == 0 {
				go func() {
					defer close(syncDone)
					c.syncLoop(ctx, sess)
				}()
			} else {
				close(syncDone)
			}
			c.streams.serve(ctx, sess)
			<-syncDone
			c.sessionEnded(sess)
			if c.cfg.Logger != nil {
				c.cfg.Logger.Warn("cluster link: session to orchestrator ended", "endpoint", ep, "orchestrator", sess.peerID, "lane", sess.lane)
			}
			if time.Since(sess.started) >= linkStableSession {
				attempt = 0
			}
		} else if ctx.Err() == nil {
			// A cover loop tries the next endpoint after any failed dial:
			// moving only on aim misses kept it on an endpoint that was
			// down while the others were up.
			turn++
			if errors.Is(err, errLinkAimMissed) {
				linkAimMisses.Add(1)
				misses++
				missed = misses <= linkAimQuickTries
			}
			if !missed && c.cfg.Logger != nil {
				c.cfg.Logger.Warn("cluster link: dial orchestrator failed", "endpoint", ep, "aim", target.id, "lane", target.lane, "error", err)
			}
		}
		if ctx.Err() != nil {
			return
		}
		var delay time.Duration
		if missed {
			delay = time.Duration(c.cfg.jitter(int64(linkAimSpread)))
		} else {
			delay = linkRedialDelay(attempt, c.cfg.jitter)
			attempt++
		}
		if err := c.cfg.sleep(ctx, delay); err != nil {
			return
		}
		linkRedials.Add(1)
	}
}

// dial opens one session to endpoint and registers it. A target with an id
// aims the dial at that node (linkAimALPN); a node that is not the target
// refuses it at the ClientHello, and dial reports errLinkAimMissed. A
// refusal looks like any failed handshake from this side, so every failed
// aimed handshake counts as a miss: the loop retries it quickly a few
// times, then backs off as for any failure. A lane past 0 is named in
// ALPN too (linkLaneALPN), and a node that does not echo it does not know
// lanes: the dial fails and the node's lanes end until its next answer.
//
// The node and lane are checked inside the handshake (VerifyConnection),
// before this end's Finished, so a wrong node sees its handshake fail and
// never takes the session: a node takes a gateway's new session on a lane
// as that lane's redial and closes the old one, and a node without lanes
// would take a lane dial as the gateway's redial and cut its only session.
func (c *LinkClient) dial(ctx context.Context, endpoint string, target linkTarget) (*linkSession, error) {
	dialCtx, cancel := context.WithTimeout(ctx, internalDialTimeout+internalTLSHandshakeTimeout)
	defer cancel()
	raw, err := c.cfg.Dial(dialCtx, "tcp", endpoint)
	if err != nil {
		return nil, err
	}
	tlsCfg := c.cfg.TLS.clientConfig()
	// The key this session presents, for moveOffOldKey. The handshake
	// calls this on this goroutine, before HandshakeContext returns.
	var ownKey string
	if get := tlsCfg.GetClientCertificate; get != nil {
		tlsCfg.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := get(info)
			if err == nil {
				ownKey = tlsCertKeyHash(cert)
			}
			return cert, err
		}
	}
	alpn := linkAimALPN(target.id)
	if alpn != "" {
		tlsCfg.NextProtos = []string{alpn}
		if target.lane > 0 {
			tlsCfg.NextProtos = append(tlsCfg.NextProtos, linkLaneALPN(target.lane))
		}
		// The base check first: with role pins, clientConfig's own
		// VerifyConnection is the pin check, and an aimed dial keeps it.
		base := tlsCfg.VerifyConnection
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if base != nil {
				if err := base(cs); err != nil {
					return err
				}
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no orchestrator certificate")
			}
			if id := ExtractPeerNodeID(cs.PeerCertificates[0]); id != target.id {
				// A node that does not check aims.
				return fmt.Errorf("%w: aimed at %q, reached %q", errLinkAimMissed, target.id, id)
			}
			if target.lane > 0 && cs.NegotiatedProtocol != linkLaneALPN(target.lane) {
				return fmt.Errorf("%w: lane %d to %q", errLinkLaneUnconfirmed, target.lane, target.id)
			}
			return nil
		}
	} else if target.lane > 0 {
		_ = raw.Close()
		return nil, fmt.Errorf("cluster link: lane %d needs an aim, and %q cannot be aimed at", target.lane, target.id)
	}
	// The endpoint's host name goes out as SNI, so a router that fronts
	// many cells can pick this one; the node is still checked as a cluster
	// node (EndpointSNI).
	conn := c.cfg.TLS.clientConnTo(raw, tlsCfg, endpoint)
	if err := conn.HandshakeContext(dialCtx); err != nil {
		_ = conn.Close()
		return nil, linkThroughProxy(c.handshakeFailed(err, alpn, target), raw, endpoint)
	}
	leaf := conn.ConnectionState().PeerCertificates[0]
	peerID := ExtractPeerNodeID(leaf)
	if peerID == "" {
		_ = conn.Close()
		return nil, errors.New("orchestrator certificate names no node id")
	}
	// Only an orchestrator node may hold the other end. Any node
	// certificate chains to the cluster CA, so without this a worker or
	// another gateway that took over the address could receive this
	// gateway's relay traffic.
	if role := ExtractPeerRole(leaf); role != JoinRoleServer {
		_ = conn.Close()
		return nil, fmt.Errorf("endpoint %s presents role %q, want %q", endpoint, role, JoinRoleServer)
	}
	mux, err := yamux.Client(conn, linkClientMuxConfig(c.cfg.Logger))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sess := &linkSession{peerID: peerID, lane: target.lane, mux: mux, started: time.Now(), endpoint: endpoint, ownKey: ownKey}
	c.reg.put(sess)
	go c.keepAlive(sess)
	c.noteUnlinked()
	if c.cfg.Logger != nil {
		c.cfg.Logger.Info("cluster link: linked to orchestrator", "endpoint", endpoint, "orchestrator", peerID, "lane", target.lane, "proxy", proxydial.Via(raw))
	}
	return sess, nil
}

// handshakeFailed is dial's error for a failed handshake, of the kind the
// dial loop acts on.
func (c *LinkClient) handshakeFailed(err error, alpn string, target linkTarget) error {
	// A pin refusal is no aim miss: the node is who it says, and its CA
	// may not sign its role. The redial backs off as for any failure.
	if errors.Is(err, ErrCAPinRefused) {
		return fmt.Errorf("tls handshake: %w", err)
	}
	if errors.Is(err, errLinkLaneUnconfirmed) {
		linkLanesUnconfirmed.Add(1)
		c.infos.endLanes(target.id)
		return err
	}
	if errors.Is(err, errLinkAimMissed) {
		return err
	}
	if alpn != "" {
		return fmt.Errorf("%w: aimed at %q: tls handshake: %v", errLinkAimMissed, target.id, err)
	}
	return fmt.Errorf("tls handshake: %w", err)
}

// linkProxy picks the proxy for the link's dials (NewLinkClient's default
// Dial): HTTPS_PROXY and NO_PROXY. Tests swap it.
var linkProxy = http.ProxyFromEnvironment

// linkThroughProxy adds to a handshake that failed on a connection through
// a proxy what a proxy that inspects TLS does to the link: it shows a
// certificate of its own, which the link refuses by design. The fix is to
// exempt the endpoint's host from inspection, which the error names. The
// error keeps its kind (errors.Is), so the dial loop acts on it as before.
func linkThroughProxy(err error, raw net.Conn, endpoint string) error {
	via := proxydial.Via(raw)
	if via == "" {
		return err
	}
	host, _, _ := net.SplitHostPort(endpoint)
	return fmt.Errorf("%w (through the proxy %s: a proxy that inspects TLS breaks the link's mutual TLS by design; exempt %s from TLS inspection)", err, via, host)
}

// Open starts a stream of kind to the orchestrator node serverID.
func (c *LinkClient) Open(ctx context.Context, serverID, kind, arg string) (net.Conn, error) {
	sess, ok := c.reg.get(serverID)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrLinkNotLinked, serverID)
	}
	return sess.open(ctx, kind, arg)
}

// Linked lists the orchestrator nodes this gateway holds a session to.
func (c *LinkClient) Linked() []string { return c.reg.peers() }

// Info is the merged view of the orchestrator nodes' sync answers: the
// orchestrator nodes and the current leader.
func (c *LinkClient) Info() LinkInfo { return c.infos.view() }

// currentInfo is Info from current answers alone, and empty when no answer
// is current (linkInfoBook.currentView). The entry hands it to workers.
func (c *LinkClient) currentInfo() LinkInfo { return c.infos.currentView() }

// syncLeader runs one sync, now, with the node the view names leader, on
// this gateway's own session to it, and hands the answer to the cut-off
// holder as the sync loop does. It reports whether that node answered as
// the leader. The shutdown return uses it, so its "returned" reaches the
// leader without waiting for the next tick.
func (c *LinkClient) syncLeader(ctx context.Context) bool {
	leader := c.infos.view().LeaderID
	sess, ok := c.reg.get(leader)
	if leader == "" || !ok {
		return false
	}
	var report LinkReport
	if c.cfg.Report != nil {
		report = c.cfg.Report()
	}
	report.Hash = linkReportHash(report.Members)
	if h := c.cfg.cutoff; h != nil {
		report.Cutoff = h.report(true)
	}
	ans, err := linkSyncExchange(ctx, sess, report)
	if err != nil {
		return false
	}
	c.infos.put(ans.LinkInfo, time.Now())
	if h := c.cfg.cutoff; h != nil {
		h.take(sess.peerID, ans)
	}
	return ans.LeaderID == ans.NodeID
}

// syncLoop sends this gateway's report on sess right away and then every
// linkSyncEvery, until the session or ctx ends.
func (c *LinkClient) syncLoop(ctx context.Context, sess *linkSession) {
	t := time.NewTicker(linkSyncEvery)
	defer t.Stop()
	// sender picks each report's form from the node's last answer: the
	// hash only, the changes, or the full list (linkReportSender).
	var sender linkReportSender
	for {
		var report LinkReport
		if c.cfg.Report != nil {
			report = c.cfg.Report()
		}
		now := time.Now()
		send := sender.next(report, now)
		if h := c.cfg.cutoff; h != nil {
			send.Cutoff = h.report(sess.peerID == c.infos.view().LeaderID)
		}
		ans, err := linkSyncExchange(ctx, sess, send)
		info := ans.LinkInfo
		sender.answered(info, err, send, report.Members, now)
		if err == nil {
			c.infos.put(info, time.Now())
			if h := c.cfg.cutoff; h != nil {
				h.take(sess.peerID, ans)
			}
			c.noteUnlinked()
			// The answer may name a node no loop can cover yet.
			c.mu.Lock()
			c.reconcileCoversLocked()
			c.mu.Unlock()
		} else if !sess.mux.IsClosed() && c.cfg.Logger != nil {
			c.cfg.Logger.Warn("cluster link: sync failed", "orchestrator", sess.peerID, "error", err)
		}
		select {
		case <-t.C:
		case <-sess.mux.CloseChan():
			return
		case <-ctx.Done():
			return
		}
	}
}

// Close stops redialing, ends every session and waits for the loops.
func (c *LinkClient) Close() error {
	c.mu.Lock()
	c.cancel()
	c.mu.Unlock()
	c.reg.closeAll()
	c.wg.Wait()
	return nil
}
