package cluster

// The link's sync exchange (BYOC Phase 1 items 3 and 4).
//
// Every linkSyncEvery each gateway opens a "sync" stream on each of its
// sessions and sends one report: the data-plane members it sees alive. The
// orchestrator node answers with what the data plane needs to reach the
// cell: its own id, the orchestrator nodes and the current leader.
//
//	gateway ── sync ──► {"members": [{node_id, role, api_url, data_plane_host}, ...]}
//	        ◄── OK ──── {"node_id", "leader_id", "servers": [...]}
//
// The report is a full-list form of the witness report (Phase 3 item 2).
// While the list is unchanged a gateway sends only its hash, and the full
// list at least every 60 s (LinkReport); reports of changes only are task
// E37 (M2). The orchestrator keeps, for each data-plane
// node, when a linked gateway last named it. A node counts as alive while a
// gateway named it recently, which is how a worker, which holds no link of
// its own, gets past the peer authorizer (ER12) and into the member list.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/aerol-ai/microvm/internal/config"
)

const (
	// LinkStreamSync is the gateway's periodic report and the answer.
	LinkStreamSync = "sync"
	// linkSyncEvery is how often a gateway syncs each session.
	linkSyncEvery = 2 * time.Second
	// linkSyncTimeout bounds one exchange.
	linkSyncTimeout = 5 * time.Second
	// linkMaxSyncBytes bounds one report or answer. 2,000 workers at
	// about 350 bytes each is 700 KB; the cap leaves room.
	linkMaxSyncBytes = 4 << 20
	// linkReportAlive is how long a report keeps a node in the member
	// list as alive: three missed syncs.
	linkReportAlive = 3 * linkSyncEvery
	// LinkAuthorizeGrace keeps a node authorized this long after the last
	// report that named it, so one link flap fails no forwarded call; the
	// deny list still refuses at once (ER6 item 4).
	LinkAuthorizeGrace = 30 * time.Second
)

// LinkMember is one node as the link carries it. The side that reaches a
// node over the link gives it a link address (linkInternalURL) and dials
// nothing else: the two private networks may use the same ranges.
//
// A gateway's report also carries each data-plane node's own API URL and
// data-plane host, as the node gossips them. Placement writes them in the
// placement record, and the cell's gateways route each sandbox's calls by
// them, inside the data plane. The orchestrator never dials them (peer
// calls take the InternalURL only, peer_dial.go). The orchestrator's
// answer (LinkInfo) carries no address: the data plane never learns the
// orchestrator's ranges.
//
// The rest is what the node gossips about itself and the orchestrator
// reads off a member as it would off gossip: the rollout's health check
// and finalize (Version, FSMOpsVersion), the dead-owner wait (Restarting),
// the per-arch files (Arch), the ingress targets (PublicHost). Left out:
// the addresses the orchestrator never dials (Raft, gossip, internal),
// the Raft-only Voter and Leader, and capacity, which workers push
// themselves (agent_capacity_push.go).
type LinkMember struct {
	NodeID        string `json:"node_id"`
	Role          string `json:"role,omitempty"`
	APIURL        string `json:"api_url,omitempty"`
	DataPlaneHost string `json:"data_plane_host,omitempty"`
	NodeName      string `json:"node_name,omitempty"`
	PublicHost    string `json:"public_host,omitempty"`
	FSMOpsVersion int    `json:"fsm_ops_version,omitempty"`
	PATScope      string `json:"pat_scope,omitempty"`
	Version       string `json:"version,omitempty"`
	Arch          string `json:"arch,omitempty"`
	Restarting    bool   `json:"restarting,omitempty"`
}

// linkMemberOf is m as a gateway reports it.
func linkMemberOf(m Member) LinkMember {
	return LinkMember{NodeID: m.NodeID, Role: m.Role, APIURL: m.APIURL, DataPlaneHost: m.DataPlaneHost,
		NodeName: m.NodeName, PublicHost: m.PublicHost, FSMOpsVersion: m.FSMOpsVersion, PATScope: m.PATScope,
		Version: m.Version, Arch: m.Arch, Restarting: m.Restarting}
}

// member is m as the orchestrator lists it: at internalURL, its link
// address.
func (m LinkMember) member(internalURL string, alive bool) Member {
	return Member{NodeID: m.NodeID, Role: m.Role, APIURL: m.APIURL, DataPlaneHost: m.DataPlaneHost,
		NodeName: m.NodeName, PublicHost: m.PublicHost, FSMOpsVersion: m.FSMOpsVersion, PATScope: m.PATScope,
		Version: m.Version, Arch: m.Arch, Restarting: m.Restarting, InternalURL: internalURL, Alive: alive}
}

// linkAddrMax bounds each address a report carries, linkTextMax each
// other text field.
const (
	linkAddrMax = 512
	linkTextMax = 256
)

// cleanLinkMember keeps a reported node's own fields only when they are
// well formed: an absolute http or https URL with a host and nothing more
// for the API URL, a bare host[:port] for the data-plane and public
// hosts, short text with no control characters for the rest, and no
// negative op version. A bad field is dropped, not the node, and each
// drop fails closed: placement skips a node with no API URL
// (missing_api_url), and the rollout counts a node with no version as not
// yet on the target.
func cleanLinkMember(m LinkMember) LinkMember {
	m.APIURL = strings.TrimSpace(m.APIURL)
	if m.APIURL != "" {
		u, err := url.Parse(m.APIURL)
		if err != nil || len(m.APIURL) > linkAddrMax || (u.Scheme != "http" && u.Scheme != "https") ||
			u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			m.APIURL = ""
		}
	}
	m.DataPlaneHost = cleanLinkHost(m.DataPlaneHost)
	m.PublicHost = cleanLinkHost(m.PublicHost)
	m.NodeName = cleanLinkText(m.NodeName)
	m.PATScope = cleanLinkText(m.PATScope)
	m.Version = cleanLinkText(m.Version)
	m.Arch = cleanLinkText(m.Arch)
	if m.FSMOpsVersion < 0 {
		m.FSMOpsVersion = 0
	}
	return m
}

func cleanLinkHost(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > linkAddrMax || strings.ContainsAny(h, "/@?# \t\r\n") {
		return ""
	}
	return h
}

func cleanLinkText(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > linkTextMax || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}

// LinkReport is what a gateway sends: the data-plane members it sees alive,
// itself included.
//
// Hash names the members' content (linkReportHash). A report with Same
// carries no members: it stands for the full report the node already
// holds under Hash. A gateway sends Same only while the node's last
// answer named that hash (LinkInfo.ReportHash), and sends the full list
// at least every linkFullReportEvery. At 2,000 workers a full report is
// about 410 KB, every 2 s on every session's sync; the hash is 32 bytes
// (BYOC M1 review P2-2). Reports of changes only are task E37 (M2).
type LinkReport struct {
	Members []LinkMember `json:"members"`
	Hash    string       `json:"hash,omitempty"`
	Same    bool         `json:"same,omitempty"`
}

// LinkInfo is what an orchestrator node answers.
type LinkInfo struct {
	NodeID   string       `json:"node_id"`
	LeaderID string       `json:"leader_id,omitempty"`
	Servers  []LinkMember `json:"servers"`
	// Lanes is how many sessions the answering node takes from each
	// gateway (link.go, lanes). A node without lanes sends none, and a
	// gateway then keeps one session to it.
	Lanes int `json:"lanes,omitempty"`
	// ReportHash is the hash of this gateway's report the node holds
	// after this sync, or none. A node that does not know hash-only
	// reports never sends one, so it always gets full reports.
	ReportHash string `json:"report_hash,omitempty"`
}

// linkFullReportEvery is the longest a gateway sends a node only its
// report's hash: a full report at least this often, changed or not.
const linkFullReportEvery = 60 * time.Second

// linkReportsSent counts a gateway's reports by form: "full" or "same"
// (the hash only).
var linkReportsSent = expvar.NewMap("aerolvm_cluster_link_reports_sent_total")

// linkReportHash names members' content, whatever their order.
func linkReportHash(members []LinkMember) string {
	sorted := slices.Clone(members)
	slices.SortFunc(sorted, func(a, b LinkMember) int { return strings.Compare(a.NodeID, b.NodeID) })
	b, err := json.Marshal(sorted)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// linkReportToSend is what a gateway sends a node: only report's hash
// while the node holds that report (held, from its last answer) and the
// last full report went under linkFullReportEvery ago; the full report
// otherwise.
func linkReportToSend(report LinkReport, held string, sinceFull time.Duration) LinkReport {
	report.Hash = linkReportHash(report.Members)
	report.Same = false
	if held != "" && held == report.Hash && sinceFull < linkFullReportEvery {
		return LinkReport{Hash: report.Hash, Same: true}
	}
	return report
}

// linkReportBook is a node's copy of each gateway's last full report, so
// a hash-only report can stand for it.
type linkReportBook struct {
	mu   sync.Mutex
	byGW map[string]linkHeldReport
	now  func() time.Time
}

type linkHeldReport struct {
	hash    string
	members []LinkMember
	at      time.Time
}

func newLinkReportBook() *linkReportBook {
	return &linkReportBook{byGW: map[string]linkHeldReport{}, now: time.Now}
}

// take turns r from gateway gw into the full report it stands for, and
// held is the hash to answer with. ok is false for a hash-only report of
// a report this node does not hold (it restarted, say): it takes nothing,
// and its answer makes the gateway send the full report next. A copy
// unused for a few full-report rounds goes: its gateway is gone.
func (b *linkReportBook) take(gw string, r LinkReport) (full LinkReport, held string, ok bool) {
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	for id, h := range b.byGW {
		if now.Sub(h.at) > 3*linkFullReportEvery {
			delete(b.byGW, id)
		}
	}
	if !r.Same {
		if r.Hash == "" {
			delete(b.byGW, gw) // an older gateway: it never sends the hash only
		} else {
			b.byGW[gw] = linkHeldReport{hash: r.Hash, members: r.Members, at: now}
		}
		return LinkReport{Members: r.Members}, r.Hash, true
	}
	h, found := b.byGW[gw]
	if !found || h.hash != r.Hash {
		return LinkReport{}, h.hash, false
	}
	h.at = now
	b.byGW[gw] = h
	return LinkReport{Members: slices.Clone(h.members)}, h.hash, true
}

func writeLinkJSON(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > linkMaxSyncBytes {
		return fmt.Errorf("cluster link: sync message of %d bytes is over the %d byte cap", len(b), linkMaxSyncBytes)
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func readLinkJSON(r io.Reader, v any) error {
	line, err := bufio.NewReaderSize(io.LimitReader(r, linkMaxSyncBytes+1), 64<<10).ReadBytes('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("cluster link: sync message cut short or over the cap: %w", err)
		}
		return err
	}
	return json.Unmarshal(line, v)
}

// linkWitness is the orchestrator's record of the gateways' reports: when
// each data-plane node was last named by any linked gateway.
//
// A lost link is not a dead fleet (D8). Every worker of a cell is reported
// by every gateway, so when no gateway has reported for linkReportAlive the
// cell is unheard, not dead: the witness answers as of the last report it
// had, and the dead-owner loop leaves owners it cannot see alone
// (dead_owner.go). Phase 3 replaces this with the full brake.
type linkWitness struct {
	now func() time.Time

	mu    sync.RWMutex
	nodes map[string]linkWitnessed
	last  time.Time // when any gateway last reported
}

type linkWitnessed struct {
	m    LinkMember
	seen time.Time
	by   string // the gateway whose report named it last
}

// linkForgetAfter drops a node no gateway has named for this long while
// the cell is heard. Until then it stays in the member list as not alive,
// as a node that left gossip does.
const linkForgetAfter = time.Hour

func newLinkWitness() *linkWitness {
	return &linkWitness{now: time.Now, nodes: map[string]linkWitnessed{}}
}

// asOfLocked is the time liveness is judged at: now while the cell is
// heard, the last report while it is not.
func (w *linkWitness) asOfLocked(now time.Time) time.Time {
	if now.Sub(w.last) > linkReportAlive {
		return w.last
	}
	return now
}

// record takes gw's report. A gateway reports for its own data plane only,
// so a member naming a server or mixed role is dropped: no gateway can
// vouch for an orchestrator node. It returns the members that are new,
// changed, or were not counted alive before, for the caller to put in the
// member list at once; the periodic refresh does the rest.
func (w *linkWitness) record(gw string, r LinkReport) []LinkMember {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	asOf := w.asOfLocked(now)
	var changed []LinkMember
	for _, m := range r.Members {
		m.NodeID = strings.TrimSpace(m.NodeID)
		if m.NodeID == "" || !CanServeDataPlaneOnly(m.Role) {
			continue
		}
		m = cleanLinkMember(m)
		prev, ok := w.nodes[m.NodeID]
		if !ok || prev.m != m || asOf.Sub(prev.seen) > linkReportAlive {
			changed = append(changed, m)
		}
		w.nodes[m.NodeID] = linkWitnessed{m: m, seen: now, by: gw}
	}
	w.last = now
	for id, n := range w.nodes {
		if now.Sub(n.seen) > linkForgetAfter {
			delete(w.nodes, id)
		}
	}
	return changed
}

// heard reports whether a gateway reported in the last linkReportAlive.
// Any report makes the cell heard, even one that names no worker: the
// witness has one clock for the whole cell, not one per worker. So a
// gateway that reports while it cannot see some workers (its own gossip
// split from them) lifts the D8 pause for them too, and the dead-owner
// loop may mark them. Phase 3's per-node brake closes this known gap;
// TestLinkAnyReportMakesTheCellHeard pins it until then.
func (w *linkWitness) heard() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return !w.last.IsZero() && w.now().Sub(w.last) <= linkReportAlive
}

// reportedWithin reports whether a gateway named nodeID in the last d.
func (w *linkWitness) reportedWithin(nodeID string, d time.Duration) bool {
	w.mu.RLock()
	n, ok := w.nodes[nodeID]
	w.mu.RUnlock()
	return ok && w.now().Sub(n.seen) <= d
}

// reportedBy is the gateway that last named nodeID, "" for none.
func (w *linkWitness) reportedBy(nodeID string) string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.nodes[nodeID].by
}

// members is every node the witness holds, alive when a gateway named it
// within linkReportAlive of asOf, sorted by id. url gives each its
// InternalURL as the orchestrator dials it (linkInternalURL).
func (w *linkWitness) members(url func(nodeID string) string) []Member {
	w.mu.RLock()
	asOf := w.asOfLocked(w.now())
	out := make([]Member, 0, len(w.nodes))
	for id, n := range w.nodes {
		out = append(out, n.m.member(url(id), asOf.Sub(n.seen) <= linkReportAlive))
	}
	w.mu.RUnlock()
	slices.SortFunc(out, func(a, b Member) int { return strings.Compare(a.NodeID, b.NodeID) })
	return out
}

// CanServeDataPlaneOnly reports whether role is a data-plane role a
// gateway may report: worker, ingress or both. Servers and mixed nodes
// hold Raft, and an empty role counts as mixed (CanOwnSandboxRole), so
// none of them is ever vouched for over the link.
func CanServeDataPlaneOnly(role string) bool {
	trimmed := strings.TrimSpace(role)
	if trimmed == "" {
		return false
	}
	for raw := range strings.SplitSeq(trimmed, ",") {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case config.NodeRoleWorker, config.NodeRoleIngress:
		default:
			return false
		}
	}
	return true
}

// linkSyncHandler is the orchestrator's handler for sync streams: it hands
// each report to onReport, a hash-only one as the full report it stands
// for, and answers with info and the report hash it holds.
func linkSyncHandler(onReport func(gw string, r LinkReport), info func() LinkInfo) LinkStreamHandler {
	book := newLinkReportBook()
	return func(_ context.Context, gw, _ string) (func(net.Conn), error) {
		return func(c net.Conn) {
			_ = c.SetDeadline(time.Now().Add(linkSyncTimeout))
			var r LinkReport
			if err := readLinkJSON(c, &r); err != nil {
				return
			}
			full, held, ok := book.take(gw, r)
			if ok {
				onReport(gw, full)
			}
			answer := info()
			answer.ReportHash = held
			_ = writeLinkJSON(c, answer)
		}, nil
	}
}

// linkSyncOnce runs one exchange on sess: send the report, read the info.
func linkSyncOnce(ctx context.Context, sess *linkSession, report LinkReport) (LinkInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, linkSyncTimeout)
	defer cancel()
	conn, err := sess.open(ctx, LinkStreamSync, "")
	if err != nil {
		return LinkInfo{}, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := writeLinkJSON(conn, report); err != nil {
		return LinkInfo{}, err
	}
	var info LinkInfo
	if err := readLinkJSON(conn, &info); err != nil {
		return LinkInfo{}, err
	}
	if info.NodeID != sess.peerID {
		return LinkInfo{}, fmt.Errorf("cluster link: sync answer names node %q on the session to %q", info.NodeID, sess.peerID)
	}
	return info, nil
}

// linkInfoBook is the gateway's record of the orchestrator nodes' answers.
type linkInfoBook struct {
	mu   sync.RWMutex
	byID map[string]linkInfoEntry
}

type linkInfoEntry struct {
	info LinkInfo
	at   time.Time
}

func newLinkInfoBook() *linkInfoBook { return &linkInfoBook{byID: map[string]linkInfoEntry{}} }

func (b *linkInfoBook) put(info LinkInfo, at time.Time) {
	b.mu.Lock()
	b.byID[info.NodeID] = linkInfoEntry{info, at}
	b.mu.Unlock()
}

func (b *linkInfoBook) drop(serverID string) {
	b.mu.Lock()
	delete(b.byID, serverID)
	b.mu.Unlock()
}

// lanes is how many sessions node serverID takes, from its own latest
// answer: 1 without one, and never more than MaxLinkLanes.
func (b *linkInfoBook) lanes(serverID string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return min(max(b.byID[serverID].info.Lanes, 1), MaxLinkLanes)
}

// endLanes keeps node serverID to one session until its next answer.
func (b *linkInfoBook) endLanes(serverID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e, ok := b.byID[serverID]; ok {
		e.info.Lanes = 0
		b.byID[serverID] = e
	}
}

// view merges the answers: every orchestrator node any answer names (the
// freshest answer's entry wins), and the leader from the freshest answer
// that names one.
func (b *linkInfoBook) view() LinkInfo {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out LinkInfo
	var leaderAt time.Time
	type seen struct {
		m  LinkMember
		at time.Time
	}
	servers := map[string]seen{}
	for _, e := range b.byID {
		if e.info.LeaderID != "" && e.at.After(leaderAt) {
			out.LeaderID, leaderAt = e.info.LeaderID, e.at
		}
		for _, s := range e.info.Servers {
			if cur, ok := servers[s.NodeID]; !ok || e.at.After(cur.at) {
				servers[s.NodeID] = seen{s, e.at}
			}
		}
	}
	for _, s := range servers {
		out.Servers = append(out.Servers, s.m)
	}
	slices.SortFunc(out.Servers, func(a, b LinkMember) int { return strings.Compare(a.NodeID, b.NodeID) })
	return out
}
