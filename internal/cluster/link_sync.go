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
// The report is the gateway's liveness report (Phase 3 item 2). While the
// list is unchanged a gateway sends only its hash; when it changes, only
// the changes, against the list the node holds; and the full list at least
// every 60 s (LinkReport, ER20). The orchestrator keeps, for each data-plane
// node, when each linked gateway last named it. A node counts as alive while
// a gateway named it recently, which is how a worker, which holds no link of
// its own, gets past the peer authorizer (ER12) and into the member list.
// The dead-owner loop reads the same record to tell a death the gateways
// confirm from one it cannot hear (liveness.go, D8).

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
	// linkInfoMaxAge is how old a node's last answer may be and still
	// count in a gateway's view next to newer ones (linkInfoBook.viewLocked).
	// A session can stay up while its syncs fail, and its last answer stays
	// in the book until the session ends. Past this age the node's syncs
	// have failed for a while: at least two in a row, each run to its
	// timeout. One failed sync, even a slow one, leaves the answer at most
	// linkSyncEvery + 2*linkSyncTimeout (12 s) old, so a short hiccup
	// changes nothing.
	linkInfoMaxAge = 3 * linkSyncTimeout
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
// (BYOC M1 review P2-2).
//
// A report with Base carries only changes (E37, ER20): Members are the
// members added or changed since the report the node holds under Base,
// Gone the ids no longer seen alive, and Hash the full list's hash after
// them. A gateway sends one only to a node whose last answer said it takes
// them (LinkInfo.Changes) and named Base: a node from before them would
// read Members as the whole list.
type LinkReport struct {
	Members []LinkMember `json:"members"`
	Hash    string       `json:"hash,omitempty"`
	Same    bool         `json:"same,omitempty"`
	Base    string       `json:"base,omitempty"`
	Gone    []string     `json:"gone,omitempty"`
	// Cutoff is the gateway's cut-off holder and the share it holds
	// (cutoff_link.go). It is not part of the member list or its hash, so
	// every form of the report carries it.
	Cutoff *LinkCutoffReport `json:"cutoff,omitempty"`
}

// LinkInfo is what an orchestrator node answers.
type LinkInfo struct {
	NodeID   string `json:"node_id"`
	LeaderID string `json:"leader_id,omitempty"`
	// LeaderTerm is the Raft term the answering node is in, which is
	// LeaderID's term once that leader's first entry reached it. A
	// gateway sends its edge state report again when it changes, though
	// LeaderID does not: a server that leads again, or a 1-server cell
	// that restarted, holds no report in its new term (#2311). 0 from a
	// node from before it.
	LeaderTerm uint64       `json:"leader_term,omitempty"`
	Servers    []LinkMember `json:"servers"`
	// Lanes is how many sessions the answering node takes from each
	// gateway (link.go, lanes). A node without lanes sends none, and a
	// gateway then keeps one session to it.
	Lanes int `json:"lanes,omitempty"`
	// ReportHash is the hash of this gateway's report the node holds
	// after this sync, or none. A node that does not know hash-only
	// reports never sends one, so it always gets full reports.
	ReportHash string `json:"report_hash,omitempty"`
	// Changes says the node takes change-only reports (LinkReport.Base).
	// A node from before them leaves it out and keeps getting full ones.
	Changes bool `json:"changes,omitempty"`
}

// linkFullReportEvery is the longest a gateway sends a node only its
// report's hash: a full report at least this often, changed or not.
const linkFullReportEvery = 60 * time.Second

// linkReportsSent counts a gateway's reports by form: "full", "same" (the
// hash only) or "changes".
var linkReportsSent = expvar.NewMap("aerolvm_cluster_link_reports_sent_total")

// livenessReportsTaken counts the reports an orchestrator node took, by
// form ("full", "same", "changes"), and "refused": a hash-only or
// change-only report it could not stand on the list it holds. A refused
// report changes nothing; the gateway sends the full list next.
var livenessReportsTaken = expvar.NewMap("aerolvm_cluster_liveness_reports_total")

// linkChangeReport is full as changes against base, the list the node
// holds under baseHash: the members added or changed, and the ids gone.
// full carries its own Hash.
func linkChangeReport(base []LinkMember, baseHash string, full LinkReport) LinkReport {
	prev := make(map[string]LinkMember, len(base))
	for _, m := range base {
		prev[m.NodeID] = m
	}
	out := LinkReport{Hash: full.Hash, Base: baseHash, Members: []LinkMember{}}
	cur := make(map[string]bool, len(full.Members))
	for _, m := range full.Members {
		cur[m.NodeID] = true
		if p, ok := prev[m.NodeID]; !ok || p != m {
			out.Members = append(out.Members, m)
		}
	}
	for id := range prev {
		if !cur[id] {
			out.Gone = append(out.Gone, id)
		}
	}
	slices.Sort(out.Gone)
	return out
}

// applyLinkChanges is held with r's changes made: r's members put in by
// id, r's gone ids taken out, sorted by id.
func applyLinkChanges(held []LinkMember, r LinkReport) []LinkMember {
	byID := make(map[string]LinkMember, len(held)+len(r.Members))
	for _, m := range held {
		byID[m.NodeID] = m
	}
	for _, m := range r.Members {
		byID[m.NodeID] = m
	}
	for _, id := range r.Gone {
		delete(byID, id)
	}
	out := make([]LinkMember, 0, len(byID))
	for _, m := range byID {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b LinkMember) int { return strings.Compare(a.NodeID, b.NodeID) })
	return out
}

// linkReportSender is one session's report state on a gateway: the list
// the node holds, by its own last answer, and when the last full list
// went. It picks each report's form: the hash only while nothing changed,
// the changes while the node takes them and holds a list this gateway
// knows, and the full list otherwise and at least every
// linkFullReportEvery.
type linkReportSender struct {
	held        string       // the hash the node's last answer named
	heldMembers []LinkMember // the list under held; nil when not known
	changes     bool         // the node's last answer took change-only reports
	fullAt      time.Time
}

// next is the report to send for report, the gateway's current list.
func (s *linkReportSender) next(report LinkReport, now time.Time) LinkReport {
	send := linkReportToSend(report, s.held, now.Sub(s.fullAt))
	if !send.Same && s.changes && s.held != "" && s.heldMembers != nil && now.Sub(s.fullAt) < linkFullReportEvery {
		return linkChangeReport(s.heldMembers, s.held, send)
	}
	return send
}

// answered takes the node's answer to sent, which stood for full, the
// gateway's list then. err is the exchange's error: with one, the node
// holds nothing this gateway knows of.
func (s *linkReportSender) answered(info LinkInfo, err error, sent LinkReport, full []LinkMember, now time.Time) {
	s.held, s.heldMembers, s.changes = "", nil, false
	if err != nil {
		return
	}
	s.held, s.changes = info.ReportHash, info.Changes
	// Changes go only against the list this sender just sent; a node that
	// holds any other list gets the hash or the full list next.
	if s.held != "" && s.held == sent.Hash {
		s.heldMembers = full
	}
	form := "full"
	switch {
	case sent.Same:
		form = "same"
	case sent.Base != "":
		form = "changes"
	default:
		s.fullAt = now
	}
	linkReportsSent.Add(form, 1)
}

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
	if r.Base != "" {
		return b.takeChangesLocked(gw, r, now)
	}
	if !r.Same {
		if r.Hash == "" {
			delete(b.byGW, gw) // an older gateway: it never sends the hash only
		} else {
			b.byGW[gw] = linkHeldReport{hash: r.Hash, members: r.Members, at: now}
		}
		livenessReportsTaken.Add("full", 1)
		return LinkReport{Members: r.Members}, r.Hash, true
	}
	h, found := b.byGW[gw]
	if !found || h.hash != r.Hash {
		livenessReportsTaken.Add("refused", 1)
		return LinkReport{}, h.hash, false
	}
	h.at = now
	b.byGW[gw] = h
	livenessReportsTaken.Add("same", 1)
	return LinkReport{Members: slices.Clone(h.members)}, h.hash, true
}

// takeChangesLocked takes a change-only report: r's changes made to the
// list held under r.Base. It is refused when this node holds another list
// (it restarted, say), and when the changes do not come out at r.Hash; a
// list that came out wrong is dropped, so the gateway sends the full list
// next. Either way the held copy is never left half changed.
func (b *linkReportBook) takeChangesLocked(gw string, r LinkReport, now time.Time) (LinkReport, string, bool) {
	h, found := b.byGW[gw]
	if r.Same || r.Hash == "" || !found || h.hash != r.Base {
		livenessReportsTaken.Add("refused", 1)
		return LinkReport{}, h.hash, false
	}
	list := applyLinkChanges(h.members, r)
	if linkReportHash(list) != r.Hash {
		delete(b.byGW, gw)
		livenessReportsTaken.Add("refused", 1)
		return LinkReport{}, "", false
	}
	b.byGW[gw] = linkHeldReport{hash: r.Hash, members: list, at: now}
	livenessReportsTaken.Add("changes", 1)
	return LinkReport{Members: slices.Clone(list)}, r.Hash, true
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

// linkWitness is the orchestrator's record of the gateways' liveness
// reports: when each data-plane node was last named, by each linked
// gateway.
//
// A lost link is not a dead fleet (D8). When no gateway has reported for
// linkReportAlive the cell is unheard, not dead: the member list answers
// as of the last report it had. The dead-owner loop asks verdict instead,
// which says a node is lost only on positive evidence: every gateway that
// named it lately has reported without it since (liveness.go).
type linkWitness struct {
	now func() time.Time
	// evidence is the evidence window: which gateways' sightings of a node
	// count, and how long this server must have heard the cell before it
	// confirms any death. Zero (every server today) is linkEvidenceWindow,
	// the brake's default window; only tests set it.
	evidence time.Duration
	// removed reports a gateway the operator deleted or called gone: it
	// never reports again, so it is no namer (verdict). nil removes none.
	// It runs outside the witness's lock.
	removed func(gatewayID string) bool

	mu       sync.RWMutex
	nodes    map[string]linkWitnessed
	last     time.Time // when any gateway last reported
	gateways map[string]linkGatewayRun
	// heardSince starts this server's current run of reports with no gap
	// longer than linkReportAlive: a restart, or a cut of this server from
	// every gateway, starts it again.
	heardSince time.Time
}

type linkWitnessed struct {
	m    LinkMember
	seen time.Time
	by   string // the gateway whose report named it last
	// seenBy is when each gateway last named it. A gateway's sighting of
	// itself is not in it: a gateway that dies cannot report itself gone,
	// so its own sightings would make its death unconfirmable.
	seenBy map[string]time.Time
}

// linkGatewayRun is one gateway's reports: the last, and the first of its
// current run. A run starts again after a gap longer than
// linkReportAlive, on a new session from the gateway (newRun), and on a
// report that names nothing, leaves out the gateway after its run named
// it, or drops more than half of the other names its last report had:
// each may be a gateway whose gossip is filling in again.
type linkGatewayRun struct {
	since, last time.Time
	// self: a report of this run named the gateway itself.
	self bool
	// named is how many nodes other than the gateway its last report named.
	named int
}

// linkConfirmAfter is how long a gateway must have reported without a gap
// before a node missing from its reports counts as lost. A gateway that
// just linked (it restarted, or a cut ended) may send a list its gossip
// has not filled in yet, and the dead-owner grace may have run out while
// the cell could not hear: without the wait, one short list would move
// sandboxes of live workers.
const linkConfirmAfter = 30 * time.Second

// witnessVerdict is what the gateways' reports say of one node.
type witnessVerdict int

const (
	// witnessAlive: a gateway named it in the last linkReportAlive.
	witnessAlive witnessVerdict = iota
	// witnessLost: positive evidence of death. Every gateway that named it
	// in its last evidence window has reported since without it, after
	// reporting for linkConfirmAfter, and this server has heard the cell
	// for a whole evidence window. The data plane lost it.
	witnessLost
	// witnessUnheard: anything else. A gateway that named it went quiet,
	// or no gateway this server heard ever named it, or this server forgot
	// it, or it has not heard the cell for a whole window yet.
	witnessUnheard
)

// linkEvidenceWindow is the evidence window when none is set: the brake's
// default window.
const linkEvidenceWindow = 5 * time.Minute

func (w *linkWitness) evidenceWindow() time.Duration {
	if w.evidence > 0 {
		return w.evidence
	}
	return linkEvidenceWindow
}

// verdict is what the gateways' reports say of nodeID. The default is
// unheard (D8: never run a sandbox twice): lost needs positive evidence.
//
// The gateways that count are those that named the node in the evidence
// window before its last sighting. That set is fixed once no gateway
// names it, so time passing never turns a silent gateway's sighting into
// "lost": one site cut off while a second site's gateway, settled, stops
// naming it (an AZ partition) stays unheard for good, until the silent
// gateway reports again or an operator acts.
//
// Memory never confirms either. A node this server never heard named, or
// forgot (linkForgetAfter), is unheard, and so is every node while this
// server has heard the cell for less than one evidence window: a server
// that restarted after a gateway went quiet never saw that gateway's
// sightings.
//
// A gateway the operator deleted or called gone (removed) is no namer: it
// never reports again, and the operator's word is the evidence for it. A
// node only it named is unheard (no namer is left).
//
// A namer's last report is not checked to come after its sighting: a
// namer that reported in the last linkReportAlive and whose last report
// named the node makes that sighting that recent, so the node is alive.
func (w *linkWitness) verdict(nodeID string) witnessVerdict {
	now := w.now()
	w.mu.RLock()
	n, ok := w.nodes[nodeID]
	if !ok {
		w.mu.RUnlock()
		return witnessUnheard
	}
	if now.Sub(n.seen) <= linkReportAlive {
		w.mu.RUnlock()
		return witnessAlive
	}
	window := w.evidenceWindow()
	if w.heardSince.IsZero() || now.Sub(w.heardSince) < window {
		w.mu.RUnlock()
		return witnessUnheard
	}
	from := n.seen.Add(-window)
	named := 0
	var quiet []string // namers that did not report, settled, since
	for gw, at := range n.seenBy {
		if at.Before(from) {
			continue
		}
		g, ok := w.gateways[gw]
		if !ok || now.Sub(g.last) > linkReportAlive || g.last.Sub(g.since) < linkConfirmAfter {
			quiet = append(quiet, gw)
			continue
		}
		named++
	}
	w.mu.RUnlock()
	for _, gw := range quiet {
		if w.removed == nil || !w.removed(gw) {
			return witnessUnheard
		}
	}
	if named == 0 {
		return witnessUnheard
	}
	return witnessLost
}

// newRun starts gw's run again: a new session from it. A gateway that
// restarted, or whose session dropped, may send lists its gossip has not
// filled in yet, so its reports count as evidence of a death only once it
// has reported for linkConfirmAfter again, however short the gap was.
func (w *linkWitness) newRun(gw string) {
	now := w.now()
	w.mu.Lock()
	defer w.mu.Unlock()
	run := w.gateways[gw]
	run.since, run.self = now, false
	w.gateways[gw] = run
}

// holds reports whether a gateway named nodeID within linkForgetAfter.
func (w *linkWitness) holds(nodeID string) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	_, ok := w.nodes[nodeID]
	return ok
}

// reporting is how many gateways reported in the last linkReportAlive.
func (w *linkWitness) reporting() int {
	now := w.now()
	w.mu.RLock()
	defer w.mu.RUnlock()
	n := 0
	for _, g := range w.gateways {
		if now.Sub(g.last) <= linkReportAlive {
			n++
		}
	}
	return n
}

// linkForgetAfter drops a node no gateway has named for this long while
// the cell is heard. Until then it stays in the member list as not alive,
// as a node that left gossip does. Once dropped it is unheard, never lost.
const linkForgetAfter = time.Hour

func newLinkWitness() *linkWitness {
	return &linkWitness{now: time.Now, nodes: map[string]linkWitnessed{}, gateways: map[string]linkGatewayRun{}}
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
	run := w.gateways[gw]
	var changed []LinkMember
	self := false
	// named counts the other nodes this report names, kept those of them
	// its last report named too (their sighting by gw is that report's).
	named, kept := 0, 0
	counted := make(map[string]bool, len(r.Members))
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
		seenBy := prev.seenBy
		if seenBy == nil {
			seenBy = map[string]time.Time{}
		}
		if m.NodeID == gw {
			// Alive now (it reports), but no namer of itself (seenBy).
			self = true
		} else {
			if !counted[m.NodeID] {
				counted[m.NodeID] = true
				named++
				if at, ok := seenBy[gw]; ok && !run.last.IsZero() && at.Equal(run.last) {
					kept++
				}
			}
			seenBy[gw] = now
		}
		w.nodes[m.NodeID] = linkWitnessed{m: m, seen: now, by: gw, seenBy: seenBy}
	}
	if w.last.IsZero() || now.Sub(w.last) > linkReportAlive {
		w.heardSince = now
	}
	w.last = now
	// A list that lost more than half of the other names the last one had
	// (all of them, when it names only the gateway) starts the run again
	// too (#2012 item 3). A gateway whose gossip lost its peers for a
	// moment, while its session stayed up, sends lists like that, and its
	// silence about the others must settle as a new session's does before
	// it counts. Half or less is a death the gateway saw, counted at once.
	shrank := run.named > 0 && 2*(run.named-kept) > run.named
	if now.Sub(run.last) > linkReportAlive || len(r.Members) == 0 || (run.self && !self) || shrank {
		run.since = now
	}
	run.last, run.self, run.named = now, self, named
	w.gateways[gw] = run
	window := w.evidenceWindow()
	for id, n := range w.nodes {
		if now.Sub(n.seen) > linkForgetAfter {
			delete(w.nodes, id)
			continue
		}
		// A sighting before the node's evidence window never counts
		// again (n.seen only moves forward), so it can go.
		for g, at := range n.seenBy {
			if at.Before(n.seen.Add(-window)) {
				delete(n.seenBy, g)
			}
		}
	}
	for g, run := range w.gateways {
		if now.Sub(run.last) > linkForgetAfter {
			delete(w.gateways, g)
		}
	}
	return changed
}

// heard reports whether a gateway reported in the last linkReportAlive.
// Any report makes the cell heard, even one that names no worker: it is
// one clock for the whole cell, which the member list uses. The dead-owner
// loop does not judge a node by it: verdict asks whether a gateway that saw
// that node lost it (TestLinkAnyReportMakesTheCellHeard).
func (w *linkWitness) heard() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return !w.last.IsZero() && w.now().Sub(w.last) <= linkReportAlive
}

// everHeard reports whether any gateway has reported since this process
// started. Before the first report the member list holds no data-plane
// node, which is not the same as a data plane that is gone.
func (w *linkWitness) everHeard() bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return !w.last.IsZero()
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
	return linkSyncHandlerCutoff(onReport, info, nil)
}

// linkSyncHandlerCutoff is linkSyncHandler with the cut-off part: cutoff
// answers the report's cut-off part (nil: none), and only a leader's
// answers it (cutoff_link_leader.go). The report's cut-off part rides
// outside the member list, so a hash-only report hands it on too.
func linkSyncHandlerCutoff(onReport func(gw string, r LinkReport), info func() LinkInfo,
	cutoff func(gw string, r *LinkCutoffReport) *LinkCutoffAnswer) LinkStreamHandler {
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
			answer := linkSessionAnswer{LinkInfo: info()}
			answer.ReportHash = held
			answer.Changes = true
			if cutoff != nil && r.Cutoff != nil {
				answer.Cutoff = cutoff(gw, r.Cutoff)
			}
			_ = writeLinkJSON(c, answer)
		}, nil
	}
}

// linkSyncOnce runs one exchange on sess: send the report, read the info.
func linkSyncOnce(ctx context.Context, sess *linkSession, report LinkReport) (LinkInfo, error) {
	ans, err := linkSyncExchange(ctx, sess, report)
	return ans.LinkInfo, err
}

// linkSyncExchange is linkSyncOnce with the whole answer, cut-off part
// included. Only the sync loop reads it, and hands the cut-off part to
// the holder alone (S1).
func linkSyncExchange(ctx context.Context, sess *linkSession, report LinkReport) (linkSessionAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, linkSyncTimeout)
	defer cancel()
	conn, err := sess.open(ctx, LinkStreamSync, "")
	if err != nil {
		return linkSessionAnswer{}, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := writeLinkJSON(conn, report); err != nil {
		return linkSessionAnswer{}, err
	}
	var ans linkSessionAnswer
	if err := readLinkJSON(conn, &ans); err != nil {
		return linkSessionAnswer{}, err
	}
	if ans.NodeID != sess.peerID {
		return linkSessionAnswer{}, fmt.Errorf("cluster link: sync answer names node %q on the session to %q", ans.NodeID, sess.peerID)
	}
	return ans, nil
}

// linkInfoBook is the gateway's record of the orchestrator nodes' answers.
type linkInfoBook struct {
	mu   sync.RWMutex
	byID map[string]linkInfoEntry
	// known is the servers of the last view that named any (view), with
	// their versions: the agent's version gates read it
	// (agentLink.serverVersions). An answer leaves the view when its node
	// holds no session, so a link outage empties the view. known keeps the
	// last servers instead: a gate that chose a new path must not flip back
	// to the old one mid-stream because the link dropped. The next answer
	// replaces them.
	//
	// Only an answer (put) sets known. A drop removes an answer and brings
	// no new fact, and the answers left can be older than the one it
	// removed: a node whose syncs stopped keeps its session and its last
	// answer. Taking their view would bring back what the newer answer
	// replaced, and could turn a gate back on.
	known []LinkMember
	// knownAt is when known was last set (the gate expvar).
	knownAt time.Time
}

type linkInfoEntry struct {
	info LinkInfo
	at   time.Time
}

func newLinkInfoBook() *linkInfoBook { return &linkInfoBook{byID: map[string]linkInfoEntry{}} }

func (b *linkInfoBook) put(info LinkInfo, at time.Time) {
	b.mu.Lock()
	b.byID[info.NodeID] = linkInfoEntry{info, at}
	b.keepKnownLocked(at)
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

// keepKnownLocked takes the view as of at into known, unless it names no
// server. The caller holds the write lock.
func (b *linkInfoBook) keepKnownLocked(at time.Time) {
	if v := b.viewLocked(at); len(v.Servers) > 0 {
		b.known, b.knownAt = v.Servers, at
	}
}

// knownServers is known: the servers the last view named, kept through an
// outage; none before the first answer.
func (b *linkInfoBook) knownServers() []LinkMember {
	s, _ := b.knownView()
	return s
}

// knownView is knownServers and when they were set: zero before the first
// answer.
func (b *linkInfoBook) knownView() ([]LinkMember, time.Time) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.Clone(b.known), b.knownAt
}

// view merges the answers: every orchestrator node any answer names (the
// freshest answer's entry wins), and the leader from the freshest answer
// that names one. Only current answers count while there are any
// (viewLocked).
func (b *linkInfoBook) view() LinkInfo { return b.viewAt(time.Now()) }

// viewAt is view as of now.
func (b *linkInfoBook) viewAt(now time.Time) LinkInfo {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.viewLocked(now)
}

// currentView is view from current answers alone: empty when none is
// current. The entry hands it to workers (LinkClient.currentInfo), so a
// gateway whose syncs all fail sends them to a gateway whose syncs work
// instead of passing on its old view.
func (b *linkInfoBook) currentView() LinkInfo { return b.currentViewAt(time.Now()) }

// currentViewAt is currentView as of now.
func (b *linkInfoBook) currentViewAt(now time.Time) LinkInfo {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if v, current := b.mergeLocked(now); current {
		return v
	}
	return LinkInfo{}
}

// viewLocked is view as of now; the caller holds the lock.
//
// An answer is current while it is no older than linkInfoMaxAge. While any
// answer is current, the view merges only those (#2233). A node whose
// session stays up while its syncs fail keeps its last answer in the book,
// and that answer must not keep a server that has left next to answers
// that work, hold an old version in known, or name an old leader while the
// current answers name none (an election). With no current answer the
// view merges them all, as through a link outage: this gateway's own
// routing keeps the last servers rather than none.
func (b *linkInfoBook) viewLocked(now time.Time) LinkInfo {
	v, _ := b.mergeLocked(now)
	return v
}

// linkAnswerCurrent reports whether an answer taken at at is current at
// now.
func linkAnswerCurrent(at, now time.Time) bool { return now.Sub(at) <= linkInfoMaxAge }

// mergeLocked is viewLocked, and whether any answer was current.
func (b *linkInfoBook) mergeLocked(now time.Time) (LinkInfo, bool) {
	current := false
	for _, e := range b.byID {
		if linkAnswerCurrent(e.at, now) {
			current = true
			break
		}
	}
	var out LinkInfo
	var leaderAt time.Time
	type seen struct {
		m  LinkMember
		at time.Time
	}
	servers := map[string]seen{}
	for _, e := range b.byID {
		if current && !linkAnswerCurrent(e.at, now) {
			continue
		}
		if e.info.LeaderID != "" && e.at.After(leaderAt) {
			// The term with the leader, from the same answer.
			out.LeaderID, out.LeaderTerm, leaderAt = e.info.LeaderID, e.info.LeaderTerm, e.at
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
	return out, current
}
