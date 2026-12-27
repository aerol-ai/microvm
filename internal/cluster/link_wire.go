package cluster

// Wiring the BYOC link into the orchestrator (Cluster) and the data plane
// (Agent): Phase 1 item 4 and Phase 2 item 1 of
// plans/managed-sandbox-plane.md. Off unless the settings are set
// (internal/config/link.go); a flat or single-node cluster never reaches
// this file.
//
//	orchestrator node (SB_CLUSTER_LINK_LISTEN)
//	  LinkServer: gateway sessions. "call" streams go into the internal
//	  server, "sync" reports into the witness, and relay streams go out to
//	  reach data-plane nodes.
//	gateway (SB_CLUSTER_ORCHESTRATOR=remote, ingress role)
//	  LinkClient to every orchestrator node, a relay handler for its data
//	  plane, and the entry for its workers' calls.
//	worker (SB_CLUSTER_ORCHESTRATOR=remote)
//	  its calls to the orchestrator go through a gateway's entry.
//
// Link addresses. A node reached over the link has no address the other
// side can dial, and the two private networks may use the same ranges, so
// the side that reaches it gives it the InternalURL
// https://<hex node id>.link.invalid:443. ".invalid" never resolves
// (RFC 2606): a dial that misses the hook fails instead of reaching
// whatever holds that address on this side. The base internal transport's
// dial sends link addresses to the link. Every per-peer client is a clone
// of it (ClientForPeer), so forwards, proxies, leader calls, signing and
// token calls all take the link with no change of their own, and each
// still pins the peer's node id in its own TLS inside the stream.

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aerol-ai/microvm/internal/config"
	"github.com/aerol-ai/microvm/internal/loglimit"
)

const (
	linkHostSuffix = ".link.invalid"
	linkURLSuffix  = linkHostSuffix + ":443"
)

// linkInternalURL is the InternalURL of a node reached over the link.
func linkInternalURL(nodeID string) string {
	return "https://" + hex.EncodeToString([]byte(nodeID)) + linkURLSuffix
}

// isLinkInternalURL reports whether raw is a link address. It is on the
// peer authorizer's path, so it only matches the form linkInternalURL
// makes.
func isLinkInternalURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") && strings.HasSuffix(raw, linkURLSuffix)
}

// linkLocalDials counts dials to a link address that a gateway or worker
// made directly, to a neighbour in its own network (hookLinkDial).
var linkLocalDials = expvar.NewInt("aerolvm_cluster_link_local_dials_total")

// linkNodeFromAddr is the node id a dial address names, if it is a link
// address.
func linkNodeFromAddr(addr string) (string, bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", false
	}
	label, ok := strings.CutSuffix(strings.ToLower(host), linkHostSuffix)
	if !ok || label == "" {
		return "", false
	}
	id, err := hex.DecodeString(label)
	if err != nil {
		return "", false
	}
	return string(id), true
}

// hookLinkDial sends client's dials to link addresses to route and every
// other dial where it went before. A route error is a dial error
// (neverReachedPeer): no byte of the call left this node.
//
// local, when set, is where this node reaches a link-address node in its
// own network. The orchestrator names every node behind the link by its
// link address, in placement targets and owner records alike, so a
// gateway forwarding a create to the worker the orchestrator picked gets
// that worker's link address. No orchestrator session leads back to a
// worker, so the gateway dials it directly, as its own gossip has it.
// Only the data plane sets local: the orchestrator never dials an address
// from the other network.
func hookLinkDial(client *http.Client, local func(nodeID string) (string, bool), route func(ctx context.Context, nodeID string) (net.Conn, error)) {
	if client == nil {
		return
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr == nil {
		return
	}
	next := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		id, ok := linkNodeFromAddr(addr)
		if !ok {
			return next(ctx, network, addr)
		}
		if local != nil {
			if direct, ok := local(id); ok {
				linkLocalDials.Add(1)
				return next(ctx, network, direct)
			}
		}
		conn, err := route(ctx, id)
		if err != nil {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
		return conn, nil
	}
}

// orchestratorLink is an orchestrator node's end of the link; nil on
// every node without SB_CLUSTER_LINK_LISTEN.
type orchestratorLink struct {
	server  *LinkServer
	witness *linkWitness
	relay   *linkRelayDialer
	addr    net.Addr // bound by listenLink
	// pushLog spaces out refused capacity pushes (capacity_push.go).
	pushLog loglimit.Limiter
}

// newOrchestratorLink builds the orchestrator end before gossip starts, so
// the member index merges the witness from its first refresh. It listens
// in listenLink, once New has set everything a stream handler reads.
// witness is nil except in tests (withLinkWitness).
func (c *Cluster) newOrchestratorLink(cfg config.Config, ct *ClusterTLS, logger *slog.Logger, witness *linkWitness) (*orchestratorLink, error) {
	if cfg.ClusterLinkListenAddr == "" {
		return nil, nil
	}
	if ct == nil || c.internalServer == nil || c.internalClient == nil {
		return nil, errors.New("SB_CLUSTER_LINK_LISTEN needs cluster TLS (SB_CLUSTER_TLS_DIR)")
	}
	if witness == nil {
		witness = newLinkWitness()
	}
	l := &orchestratorLink{witness: witness}
	l.witness.removed = c.nodeRemoved
	srv, err := NewLinkServer(LinkServerConfig{
		TLS:       ct,
		Authorize: c.authorizeLinkGateway,
		Handlers: map[string]LinkStreamHandler{
			LinkStreamCall: c.internalServer.linkCallHandler(),
			LinkStreamSync: linkSyncHandlerCutoff(c.recordLinkReport, c.linkInfo, c.cutoffLinkAnswer),
		},
		Lanes:    cfg.ClusterLinkLanes,
		OnLink:   c.linkGatewayLinked,
		OnUnlink: c.linkGatewayGone,
		Logger:   logger,
	})
	if err != nil {
		return nil, err
	}
	l.server = srv
	l.relay = newLinkRelayDialer(srv)
	l.relay.hint = l.witness.reportedBy
	hookLinkDial(c.internalClient, nil, l.relay.dialNode)
	return l, nil
}

// members is what the member index merges: every node the witness holds,
// at its link address.
func (l *orchestratorLink) members() []Member {
	return l.witness.members(linkInternalURL)
}

// authorizeLinkGateway runs after a gateway's certificate checked out:
// the same deny list and admitted-key check as the internal server.
func (c *Cluster) authorizeLinkGateway(nodeID string, leaf *x509.Certificate) error {
	if c.refuseDeniedPeer(nodeID) {
		return fmt.Errorf("node %s is deleted", nodeID)
	}
	return c.CheckPeerKey(nodeID, leaf)
}

// recordLinkReport takes a gateway's report. An id gossip holds is
// dropped first: a report never stands for an orchestrator node, whatever
// role it names.
func (c *Cluster) recordLinkReport(gw string, r LinkReport) {
	kept := make([]LinkMember, 0, len(r.Members))
	for _, m := range r.Members {
		if m.NodeID == c.nodeID {
			continue
		}
		if cur, ok := c.gossip.lookupMember(m.NodeID); ok && !isLinkInternalURL(cur.InternalURL) {
			continue
		}
		kept = append(kept, m)
	}
	changed := c.link.witness.record(gw, LinkReport{Members: kept})
	put := make([]Member, 0, len(changed))
	for _, m := range changed {
		put = append(put, m.member(linkInternalURL(m.NodeID), true))
	}
	c.gossip.upsertLinkMembers(put)
}

// linkInfo is the sync answer: this node, the leader, the term and the
// orchestrator nodes. Each node carries its FSM ops version: a remote cell
// has no orchestrator node in its gossip, so its version gates read them
// here (Agent.controlPlaneAtLeast). A node from before this sent none,
// which reads as 0 and holds every gate.
func (c *Cluster) linkInfo() LinkInfo {
	info := LinkInfo{NodeID: c.nodeID, LeaderID: c.Leader(), Lanes: c.link.server.Lanes()}
	if c.leaderTermHook != nil || (c.raft != nil && c.raft.raft != nil) {
		_, info.LeaderTerm = c.leaderTerm()
	}
	for _, m := range c.gossip.currentMemberIndex().controlPlaneSnapshot() {
		info.Servers = append(info.Servers, LinkMember{NodeID: m.NodeID, Role: m.Role, FSMOpsVersion: m.FSMOpsVersion})
	}
	return info
}

// dropLinkPeer ends a deleted node's link sessions to this node at once,
// where the deny is applied; the other orchestrator nodes end theirs at
// the gateway's next sync (LinkServer.recheck). It forgets the node's
// relay route too; elsewhere it goes at the first relay that fails.
func (c *Cluster) dropLinkPeer(nodeID string) {
	if c.link != nil {
		c.link.server.DropPeer(nodeID)
		c.link.relay.forget(nodeID)
	}
}

// linkGatewayLinked starts the gateway's run of reports again on a new
// sync session (lane 0, the one its reports ride). A gateway that
// restarted opens every lane again, and may send lists its gossip has not
// filled in yet; its reports confirm no death until it has reported for
// linkConfirmAfter on the new session (linkWitness.newRun), however short
// the gap. Another lane coming back stops no report, so it starts nothing.
func (c *Cluster) linkGatewayLinked(gw string, lane int) {
	if lane == 0 && c.link != nil {
		c.link.witness.newRun(gw)
	}
}

// nodeRemoved reports a node the operator deleted (on every server, from
// the FSM) or called gone (on the leader that took the call).
func (c *Cluster) nodeRemoved(nodeID string) bool {
	return c.fsm.isNodeDenied(nodeID) || c.gone.isGone(nodeID)
}

// linkGatewayGone drops the cached clients whose connections rode the
// gateway's session.
func (c *Cluster) linkGatewayGone(gw string) {
	for _, id := range c.link.relay.gatewayGone(gw) {
		c.invalidatePeerClient(id)
	}
}

// listenLink starts serving gateway sessions.
func (c *Cluster) listenLink(addr string) error {
	if c.link == nil {
		return nil
	}
	// The share driver before the first session: a sync answers from it.
	if c.cutoffLink == nil {
		c.cutoffLink = c.newCutoffLinkLeader()
		c.cutoffLink.start()
	}
	bound, err := c.link.server.Listen(addr)
	if err != nil {
		return err
	}
	c.link.addr = bound
	if c.logger != nil {
		c.logger.Info("cluster link: listening for gateways", "addr", bound.String())
	}
	return nil
}

// peerAuthorizer is the internal server's membership check: alive in
// gossip, or, on an orchestrator node with the link, a linked gateway or a
// node a gateway reported within LinkAuthorizeGrace (ER6 item 4, ER12).
// The deny check runs before it either way.
func (c *Cluster) peerAuthorizer(gn *gossipNode) func(string) bool {
	return func(nodeID string) bool {
		if m, ok := gn.lookupMember(nodeID); ok && m.Alive && !isLinkInternalURL(m.InternalURL) {
			return true
		}
		l := c.link
		return l != nil && (l.server.IsLinked(nodeID) || l.witness.reportedWithin(nodeID, LinkAuthorizeGrace))
	}
}

// agentLink is a remote-mode gateway's or worker's way to the
// orchestrator; nil without SB_CLUSTER_ORCHESTRATOR=remote.
type agentLink struct {
	// client and entry are a gateway's.
	client *LinkClient
	entry  *LinkEntry
	// dialer and info are a worker's: its calls go through an entry, and
	// info is the last good answer to an entry "info".
	dialer *linkEntryDialer
	info   atomic.Pointer[LinkInfo]
	// infoAt is when info was last stored, in unix seconds (the gate
	// expvar); 0 before the first answer.
	infoAt atomic.Int64
	// push sends this node's capacity to the orchestrator
	// (agent_capacity_push.go); nil on a node without the worker role.
	push *capacityPusher
	// watch re-reads a gateway's orchestrator file (link_reload.go).
	watch *orchestratorFileWatch
	// cutoff is a gateway's cut-off holder (cutoff_holder.go).
	cutoff *cutoffHolder
	// edge sends a gateway's edge state report to the cell
	// (agent_edge_report.go); nil without SB_CLUSTER_EDGE_REPORT_FILE.
	edge *edgeReporter

	stop context.CancelFunc
	wg   sync.WaitGroup
}

// startAgentLink sets up the agent's end of the link. It runs after gossip
// and before anything asks for an orchestrator node.
func (a *Agent) startAgentLink(cfg config.Config, ct *ClusterTLS) error {
	if !cfg.OrchestratorRemote() {
		return nil
	}
	if ct == nil || a.internalClient == nil {
		return errors.New("SB_CLUSTER_ORCHESTRATOR=remote needs cluster TLS (SB_CLUSTER_TLS_DIR)")
	}
	l := &agentLink{}
	if cfg.IsIngress() {
		data, err := os.ReadFile(cfg.ClusterOrchestratorFile)
		if err != nil {
			return fmt.Errorf("orchestrator file: %w", err)
		}
		f, err := config.ParseOrchestratorFile(data)
		if err != nil {
			return err
		}
		logUnknownOrchestratorFields(a.logger, cfg.ClusterOrchestratorFile, f)
		policy, err := newLinkRelayPolicy(a.nodeID, cfg.ClusterInternalListenAddr, a.gossip.lookupMember)
		if err != nil {
			return err
		}
		// The cut-off holder lives in the data dir, so a replaced pod
		// (a new emptyDir) is a new holder (cutoff_holder.go).
		if cfg.DBPath != "" {
			h, err := openCutoffHolder(filepath.Dir(cfg.DBPath), cfg.ClusterCutoffOptOut, a.CellGeneration, a.logger)
			if err != nil {
				return err
			}
			l.cutoff = h
		}
		client, err := NewLinkClient(LinkClientConfig{
			TLS:       ct,
			Endpoints: f.Endpoints,
			Handlers:  map[string]LinkStreamHandler{LinkStreamRelay: policy.handler()},
			Report:    a.linkReport,
			Logger:    a.logger,
			cutoff:    l.cutoff,
		})
		if err != nil {
			return err
		}
		ln, err := net.Listen("tcp", cfg.ClusterLinkEntryListenAddr)
		if err != nil {
			_ = client.Close()
			return fmt.Errorf("cluster link: entry listen on %q: %w", cfg.ClusterLinkEntryListenAddr, err)
		}
		client.Start()
		l.client = client
		l.entry = NewLinkEntry(ln, client, a.logger)
		l.watch = &orchestratorFileWatch{
			path: cfg.ClusterOrchestratorFile, every: orchestratorFileEvery, good: data,
			apply: client.SetEndpoints, logger: a.logger,
		}
		hookLinkDial(a.internalClient, a.localPeerAddr, func(ctx context.Context, serverID string) (net.Conn, error) {
			return client.Open(ctx, serverID, LinkStreamCall, "")
		})
	} else {
		port := cfg.LinkEntryPort()
		l.dialer = newLinkEntryDialer(func() []string { return a.gatewayEntries(port) })
		hookLinkDial(a.internalClient, a.localPeerAddr, l.dialer.dialServer)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.stop = cancel
	if l.dialer != nil {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.refreshInfo(ctx)
		}()
	}
	if l.watch != nil {
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.watch.run(ctx)
		}()
	}
	// The orchestrator pulls no node behind the link (capacity_push.go).
	if cfg.IsWorker() {
		l.push = &capacityPusher{servers: l.servers, leader: func() string { return l.view().LeaderID },
			send: a.sendCapacityPush, logger: a.logger, boot: newPushEpoch()}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.push.run(ctx, cfg.ClusterCapacityGossipInterval)
		}()
	}
	// The edge state report goes only from a gateway, which holds the
	// link session the cell checks it came over (edge_state_link.go).
	if l.client != nil && cfg.ClusterEdgeReportFile != "" {
		l.edge = &edgeReporter{path: cfg.ClusterEdgeReportFile, leader: func() (string, uint64) {
			v := l.view()
			return v.LeaderID, v.LeaderTerm
		},
			servers: l.servers, send: a.sendEdgeReport, logger: a.logger}
		l.wg.Add(1)
		go func() {
			defer l.wg.Done()
			l.edge.run(ctx, edgeReportPoll)
		}()
	}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		a.watchCellLink(ctx, l)
	}()
	a.link = l
	return nil
}

// localPeerAddr is where this node reaches nodeID inside its own network
// (hookLinkDial): a data-plane member its gossip holds at a real internal
// address, as host:port. An orchestrator node, or a node only the link
// names, is not local; their calls take the link.
func (a *Agent) localPeerAddr(nodeID string) (string, bool) {
	m, ok := a.gossip.lookupMember(nodeID)
	if !ok || !CanServeDataPlaneOnly(m.Role) || isLinkInternalURL(m.InternalURL) || validatePeerInternalURL(m.InternalURL) != nil {
		return "", false
	}
	u, err := url.Parse(strings.TrimSpace(m.InternalURL))
	if err != nil {
		return "", false
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port), true
}

// linkReport is what a gateway reports on each sync: the data-plane
// members its gossip sees alive, itself included, each with the API URL
// and data-plane host it gossips (placement records them; LinkMember).
func (a *Agent) linkReport() LinkReport {
	var r LinkReport
	for _, m := range a.gossip.members() {
		if m.Alive && CanServeDataPlaneOnly(m.Role) {
			r.Members = append(r.Members, linkMemberOf(m))
		}
	}
	return r
}

// gatewayEntries is where a worker can reach a gateway's entry: each live
// gateway's internal host, on the entry port.
func (a *Agent) gatewayEntries(port string) []string {
	var out []string
	for _, m := range a.gossip.members() {
		if !m.Alive || m.NodeID == a.nodeID || !CanServeIngressRole(m.Role) || strings.TrimSpace(m.Role) == "" {
			continue
		}
		if addr, ok := linkEntryAddr(m.InternalURL, port); ok {
			out = append(out, addr)
		}
	}
	return out
}

// refreshInfo asks an entry for the cell's view right away and then every
// linkSyncEvery. A failed ask keeps the last good answer: a worker whose
// gateways are all gone has no way to call anyway, and one that comes back
// should not wait for a fresh list. An answer that names no orchestrator
// node never replaces one that does: with no node in view the worker
// would stop calling at all (doControlPlaneBytes).
func (l *agentLink) refreshInfo(ctx context.Context) {
	t := time.NewTicker(linkSyncEvery)
	defer t.Stop()
	for {
		if info, err := l.dialer.info(ctx); err == nil && len(info.Servers) > 0 {
			l.info.Store(&info)
			l.infoAt.Store(time.Now().Unix())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// view is the agent's current view of the orchestrator.
func (l *agentLink) view() LinkInfo {
	if l.client != nil {
		return l.client.Info()
	}
	if p := l.info.Load(); p != nil {
		return *p
	}
	return LinkInfo{}
}

// servers is controlPlaneMembers in remote mode: the orchestrator nodes at
// their link addresses, in random order.
func (l *agentLink) servers() []Member {
	info := l.view()
	out := make([]Member, 0, len(info.Servers))
	for _, s := range info.Servers {
		out = append(out, Member{NodeID: s.NodeID, Role: s.Role, InternalURL: linkInternalURL(s.NodeID), Alive: true, FSMOpsVersion: s.FSMOpsVersion})
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// serverVersions is the orchestrator nodes for the agent's version gates
// (Agent.controlPlaneAtLeast), with the version each advertises: the last
// sync answer that named any, kept through a link outage. A gateway reads
// its own record (linkInfoBook.knownView); a worker, the last good
// answer from an entry, which refreshInfo never clears. None before the
// first answer.
func (l *agentLink) serverVersions() []LinkMember {
	s, _ := l.serverView()
	return s
}

// serverView is serverVersions and when that list last came from an
// answer: zero before the first.
func (l *agentLink) serverView() ([]LinkMember, time.Time) {
	if l.client != nil {
		return l.client.infos.knownView()
	}
	p := l.info.Load()
	if p == nil {
		return nil, time.Time{}
	}
	var at time.Time
	if s := l.infoAt.Load(); s > 0 {
		at = time.Unix(s, 0)
	}
	return p.Servers, at
}

// isServer reports whether nodeID is an orchestrator node in the current
// view: the agent's internal server lets those call it (the orchestrator
// reaches a worker through a relay stream).
func (l *agentLink) isServer(nodeID string) bool {
	_, ok := l.server(nodeID)
	return ok
}

// server is the orchestrator node nodeID as the current view has it, at
// its link address and alive, as servers lists it.
func (l *agentLink) server(nodeID string) (Member, bool) {
	for _, s := range l.view().Servers {
		if s.NodeID == nodeID && nodeID != "" {
			return Member{NodeID: s.NodeID, Role: s.Role, InternalURL: linkInternalURL(s.NodeID), Alive: true}, true
		}
	}
	return Member{}, false
}

func (l *agentLink) close() {
	if l == nil {
		return
	}
	if l.stop != nil {
		l.stop()
	}
	if l.entry != nil {
		_ = l.entry.Close()
	}
	if l.client != nil {
		_ = l.client.Close()
	}
	l.wg.Wait()
}

// peerAuthorizer is the agent's internal server membership check: alive in
// gossip, or an orchestrator node in remote mode.
func (a *Agent) peerAuthorizer(gn *gossipNode) func(string) bool {
	return func(nodeID string) bool {
		if m, ok := gn.lookupMember(nodeID); ok && m.Alive {
			return true
		}
		return a.link != nil && a.link.isServer(nodeID)
	}
}
