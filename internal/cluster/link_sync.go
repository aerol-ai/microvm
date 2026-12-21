package cluster

// The link's sync exchange (BYOC Phase 1 items 3 and 4).
//
// Every linkSyncEvery each gateway opens a "sync" stream on each of its
// sessions and sends one report: the data-plane members it sees alive. The
// orchestrator node answers with what the data plane needs to reach the
// cell: its own id, the orchestrator nodes and the current leader.
//
//	gateway ── sync ──► {"members": [{node_id, role, internal_url}, ...]}
//	        ◄── OK ──── {"node_id", "leader_id", "servers": [...]}
//
// The report is a first, full-list form of the witness report (Phase 3
// item 2; ER20 cuts it to changes plus a full list every 60 s once the
// spike measures its size). The orchestrator keeps the last report from
// each linked gateway. A data-plane node counts as reported alive while a
// linked gateway reported it recently, which is how a worker, which holds
// no link of its own, gets past the peer authorizer (ER12) and into the
// member list.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// LinkStreamSync is the gateway's periodic report and the answer.
	LinkStreamSync = "sync"
	// linkSyncEvery is how often a gateway syncs each session.
	linkSyncEvery = 2 * time.Second
	// linkSyncTimeout bounds one exchange.
	linkSyncTimeout = 5 * time.Second
	// linkMaxSyncBytes bounds one report or answer. 2,000 workers at
	// about 150 bytes each is 300 KB; the cap leaves room.
	linkMaxSyncBytes = 4 << 20
	// linkReportAlive is how long a report keeps a node in the member
	// list as alive: three missed syncs.
	linkReportAlive = 3 * linkSyncEvery
	// LinkAuthorizeGrace keeps a node authorized this long after the last
	// report that named it, so one link flap fails no forwarded call; the
	// deny list still refuses at once (ER6 item 4).
	LinkAuthorizeGrace = 30 * time.Second
)

// LinkMember is one node as the link carries it.
type LinkMember struct {
	NodeID      string `json:"node_id"`
	Role        string `json:"role,omitempty"`
	InternalURL string `json:"internal_url,omitempty"`
}

// LinkReport is what a gateway sends: the data-plane members it sees alive,
// itself included.
type LinkReport struct {
	Members []LinkMember `json:"members"`
}

// LinkInfo is what an orchestrator node answers.
type LinkInfo struct {
	NodeID   string       `json:"node_id"`
	LeaderID string       `json:"leader_id,omitempty"`
	Servers  []LinkMember `json:"servers"`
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

// linkWitness is the orchestrator's record of the gateways' reports.
type linkWitness struct {
	now func() time.Time

	mu      sync.RWMutex
	reports map[string]linkWitnessReport // gateway id → its last report
}

type linkWitnessReport struct {
	at      time.Time
	members map[string]LinkMember
}

func newLinkWitness() *linkWitness {
	return &linkWitness{now: time.Now, reports: map[string]linkWitnessReport{}}
}

// record keeps gw's report. A gateway reports for its own data plane only,
// so a member naming a server role is dropped: no gateway can vouch for an
// orchestrator node.
func (w *linkWitness) record(gw string, r LinkReport) {
	members := make(map[string]LinkMember, len(r.Members))
	for _, m := range r.Members {
		m.NodeID = strings.TrimSpace(m.NodeID)
		if m.NodeID == "" || !CanServeDataPlaneOnly(m.Role) {
			continue
		}
		members[m.NodeID] = m
	}
	w.mu.Lock()
	w.reports[gw] = linkWitnessReport{at: w.now(), members: members}
	w.mu.Unlock()
}

// forget drops gw's report when its session ends.
func (w *linkWitness) forget(gw string) {
	w.mu.Lock()
	delete(w.reports, gw)
	w.mu.Unlock()
}

// reportedWithin reports whether a gateway named nodeID in a report no
// older than d.
func (w *linkWitness) reportedWithin(nodeID string, d time.Duration) bool {
	cutoff := w.now().Add(-d)
	w.mu.RLock()
	defer w.mu.RUnlock()
	for _, r := range w.reports {
		if r.at.Before(cutoff) {
			continue
		}
		if _, ok := r.members[nodeID]; ok {
			return true
		}
	}
	return false
}

// members is every node a recent report names, freshest report first.
func (w *linkWitness) members() []Member {
	cutoff := w.now().Add(-linkReportAlive)
	w.mu.RLock()
	defer w.mu.RUnlock()
	type seen struct {
		m  LinkMember
		at time.Time
	}
	byID := map[string]seen{}
	for _, r := range w.reports {
		if r.at.Before(cutoff) {
			continue
		}
		for id, m := range r.members {
			if cur, ok := byID[id]; !ok || r.at.After(cur.at) {
				byID[id] = seen{m, r.at}
			}
		}
	}
	out := make([]Member, 0, len(byID))
	for _, s := range byID {
		out = append(out, Member{NodeID: s.m.NodeID, Role: s.m.Role, InternalURL: s.m.InternalURL, Alive: true})
	}
	slices.SortFunc(out, func(a, b Member) int { return strings.Compare(a.NodeID, b.NodeID) })
	return out
}

// CanServeDataPlaneOnly reports whether role is a data-plane role a
// gateway may report: worker or ingress. Servers and mixed nodes hold
// Raft and are never vouched for over the link.
func CanServeDataPlaneOnly(role string) bool {
	switch strings.TrimSpace(role) {
	case JoinRoleWorker, JoinRoleIngress:
		return true
	}
	return false
}

// linkSyncHandler is the orchestrator's handler for sync streams.
func linkSyncHandler(w *linkWitness, info func() LinkInfo) LinkStreamHandler {
	return func(_ context.Context, gw, _ string) (func(net.Conn), error) {
		return func(c net.Conn) {
			_ = c.SetDeadline(time.Now().Add(linkSyncTimeout))
			var r LinkReport
			if err := readLinkJSON(c, &r); err != nil {
				return
			}
			w.record(gw, r)
			_ = writeLinkJSON(c, info())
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
