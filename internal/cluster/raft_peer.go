package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"expvar"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
)

// The Raft transport requires a server certificate. Only server nodes run
// Raft (cluster.New; workers and gateways run an Agent with no Raft
// transport), and the join service, adopt and renewal stamp each node's
// certificate with its admitted role. The cluster CA signs workers and
// gateways too, so the chain check alone does not tell a server from them.
// So every Raft connection, accepted or dialed, also passes
// raftPeerPolicy.check.
//
// The rule, for the peer's certificate naming node N:
//  1. It names a role (DNS role: or URI aerolvm-role:) that is not
//     exactly server: refused, in every mode.
//  2. N's admitted record, when this node has one, says server. The record
//     wins over the certificate, as in PeerRole: a certificate cannot raise
//     a worker.
//  3. It names no role (a legacy certificate: cluster-sign-node.sh signs
//     none): refused under SB_CLUSTER_RAFT_REQUIRE_ROLE. Without it, taken
//     as before; when N has no record either (a scripted cluster before
//     adopt), counted and logged.
//  4. A revoked key, or a certificate issued before N was deleted, is
//     refused.
//  5. On a dial, when the address is a server in this node's latest Raft
//     configuration, N must be that server.
//
// The admitted key itself is not matched, as the internal listener does
// (CheckPeerKey): after a renewal the leader shows a new key that a lagging
// follower learns only from a Raft entry, so the follower would refuse the
// leader and never catch up. A record's role does not change on a rekey,
// so rule 2 holds on a lagging follower too.

// ErrRaftPeerNotServer refuses a Raft connection whose peer certificate is
// not a server's.
var ErrRaftPeerNotServer = errors.New("cluster raft tls: the peer's certificate is not a server's")

var (
	// raftPeerRefusals counts refused Raft handshakes by reason (key), one
	// of raftPeerRefusalReasons.
	raftPeerRefusals = expvar.NewMap("aerolvm_cluster_raft_peer_refusals_total")
	// raftLegacyCertPeers counts Raft handshakes taken from a certificate
	// that names no role (rule 3: no record, switch off).
	raftLegacyCertPeers = expvar.NewInt("aerolvm_cluster_raft_legacy_cert_handshakes_total")
)

// Raft refusal reasons, the keys of raftPeerRefusals.
const (
	raftPeerNotServer       = "not_server"
	raftPeerNoNodeID        = "no_node_id"
	raftPeerRecordNotServer = "record_not_server"
	raftPeerNoRole          = "no_role"
	raftPeerTombstoned      = "tombstoned"
	raftPeerWrongNode       = "wrong_node"
)

// raftPeerRefusalReasons is every key of raftPeerRefusals. The alert
// SandboxdClusterRaftPeerRefused reads all of them.
var raftPeerRefusalReasons = []string{raftPeerNotServer, raftPeerNoNodeID, raftPeerRecordNotServer, raftPeerNoRole, raftPeerTombstoned, raftPeerWrongNode}

func init() {
	// Every series exists from the start, at 0 (#2074). A key first made
	// by a refusal would be born at 1, and increase() sees no rise in a
	// series that starts there, so a node's first refusal would not count
	// toward SandboxdClusterRaftPeerRefused.
	for _, reason := range raftPeerRefusalReasons {
		raftPeerRefusals.Add(reason, 0)
	}
}

// raftPeerPolicy is one node's Raft peer rule, shared by its listener and
// its dials.
type raftPeerPolicy struct {
	requireRole bool
	logger      *slog.Logger
	// trust reads the FSM's admitted records and tombstones (lock-free);
	// nil: none (a stream layer with no FSM, as in a unit test).
	trust func() *peerTrustView
	// servers is the latest Raft configuration's servers, set once Raft
	// runs; before that rule 5 has nothing to bind to.
	servers atomic.Pointer[func() []raft.Server]
	// logged bounds the warnings: one per reason and node per minute.
	logMu  sync.Mutex
	logged map[string]time.Time
}

func newRaftPeerPolicy(requireRole bool, trust func() *peerTrustView, logger *slog.Logger) *raftPeerPolicy {
	return &raftPeerPolicy{requireRole: requireRole, trust: trust, logger: logger}
}

// setServers gives rule 5 the latest Raft configuration.
func (p *raftPeerPolicy) setServers(fn func() []raft.Server) {
	if p != nil && fn != nil {
		p.servers.Store(&fn)
	}
}

// raftServersOf reads r's latest configuration. GetConfiguration reads a
// copy raft keeps for it (no trip through raft's main loop), so a dial
// never waits on raft.
func raftServersOf(r *raft.Raft) func() []raft.Server {
	return func() []raft.Server {
		return r.GetConfiguration().Configuration().Servers
	}
}

// check is the rule for one handshake; dialed is the address this node
// dialed, "" on the listener.
func (p *raftPeerPolicy) check(cs tls.ConnectionState, dialed string) error {
	if p == nil {
		return nil
	}
	var leaf *x509.Certificate
	if len(cs.PeerCertificates) > 0 {
		leaf = cs.PeerCertificates[0]
	}
	nodeID := ExtractPeerNodeID(leaf)
	reason, legacy, err := p.refusal(nodeID, leaf, dialed)
	if err != nil {
		raftPeerRefusals.Add(reason, 1)
		p.warn(reason, nodeID, "cluster: refused a Raft connection", "peer", nodeID, "reason", reason, "dialed", dialed, "err", err)
		return err
	}
	if legacy {
		raftLegacyCertPeers.Add(1)
		p.warn("legacy", nodeID, "cluster: a Raft peer's certificate names no role; it is taken as a legacy server certificate. Re-sign it with a role (sandboxd adopt, then renewal), then set SB_CLUSTER_RAFT_REQUIRE_ROLE=true",
			"peer", nodeID, "dialed", dialed)
	}
	return nil
}

// refusal applies the rule: the reason and error when refused, and
// whether a legacy certificate was taken.
func (p *raftPeerPolicy) refusal(nodeID string, leaf *x509.Certificate, dialed string) (string, bool, error) {
	if leaf == nil || nodeID == "" {
		return raftPeerNoNodeID, false, fmt.Errorf("%w: the certificate names no node:<id>", ErrRaftPeerNotServer)
	}
	var view *peerTrustView
	if p.trust != nil {
		view = p.trust()
	}
	named := certNamesRole(leaf)
	if role := ExtractPeerRole(leaf); named && role != JoinRoleServer {
		return raftPeerNotServer, false, fmt.Errorf("%w: node %s's certificate names role %q", ErrRaftPeerNotServer, nodeID, role)
	}
	rec, admitted := view.admittedRecord(nodeID)
	if admitted && !rec.IsServer() {
		return raftPeerRecordNotServer, false, fmt.Errorf("%w: node %s was admitted as %q", ErrRaftPeerNotServer, nodeID, rec.Role)
	}
	if !named && p.requireRole {
		return raftPeerNoRole, false, fmt.Errorf("%w: node %s's certificate names no role (SB_CLUSTER_RAFT_REQUIRE_ROLE)", ErrRaftPeerNotServer, nodeID)
	}
	legacy := !named && !admitted
	if view.tombstoned(nodeID, leaf, time.Now().UnixNano()) {
		return raftPeerTombstoned, false, fmt.Errorf("%w: node %s", ErrPeerKeyRevoked, nodeID)
	}
	if dialed != "" {
		if want, ok := p.serverAt(dialed); ok && want != nodeID {
			return raftPeerWrongNode, false, fmt.Errorf("%w: %s is Raft server %s, and it showed node %s's certificate", ErrRaftPeerNotServer, dialed, want, nodeID)
		}
	}
	return "", legacy, nil
}

// serverAt is the ID of the server at addr in the latest configuration.
func (p *raftPeerPolicy) serverAt(addr string) (string, bool) {
	fn := p.servers.Load()
	if fn == nil {
		return "", false
	}
	for _, s := range (*fn)() {
		if string(s.Address) == addr {
			return string(s.ID), true
		}
	}
	return "", false
}

// warn logs at most once a minute per reason and node: a refused peer
// redials on Raft's backoff, and a legacy one connects for its whole life.
func (p *raftPeerPolicy) warn(reason, nodeID, msg string, args ...any) {
	if p.logger == nil {
		return
	}
	key := reason + "\x00" + nodeID
	now := time.Now()
	p.logMu.Lock()
	if p.logged == nil || len(p.logged) >= 1024 {
		p.logged = map[string]time.Time{}
	}
	last, ok := p.logged[key]
	due := !ok || now.Sub(last) >= time.Minute
	if due {
		p.logged[key] = now
	}
	p.logMu.Unlock()
	if due {
		p.logger.Warn(msg, args...)
	}
}

// wrap returns cfg with check after its own VerifyConnection; dialed as
// in check.
func (p *raftPeerPolicy) wrap(cfg *tls.Config, dialed string) *tls.Config {
	if p == nil {
		return cfg
	}
	out := cfg.Clone()
	base := cfg.VerifyConnection
	out.VerifyConnection = func(cs tls.ConnectionState) error {
		if base != nil {
			if err := base(cs); err != nil {
				return err
			}
		}
		return p.check(cs, dialed)
	}
	return out
}

// checkOwnRaftCertificate checks this node's own certificate against the
// rule its Raft peers apply. With the switch on, a node whose certificate
// does not name server refuses to start, with the reason, before any peer
// refuses it. With it off, it only warns: a single-server cluster has no
// peer to refuse it, and an upgrade must not stop a node that ran before.
func checkOwnRaftCertificate(t *ClusterTLS, requireRole bool, logger *slog.Logger) error {
	leaf := t.selfLeaf()
	if leaf != nil && ExtractPeerRole(leaf) == JoinRoleServer {
		return nil
	}
	named := leaf != nil && certNamesRole(leaf)
	role := ExtractPeerRole(leaf)
	if requireRole {
		if named {
			return fmt.Errorf("raft setup: SB_CLUSTER_RAFT_REQUIRE_ROLE: this node's certificate names role %q, and a Raft server's must name server", role)
		}
		return errors.New("raft setup: SB_CLUSTER_RAFT_REQUIRE_ROLE: this node's certificate names no role, and a Raft server's must name server (re-sign it: sandboxd adopt, then renewal)")
	}
	if logger != nil {
		if named {
			logger.Warn("cluster: this node runs Raft, and its certificate names another role: other servers refuse its Raft connections", "role", role)
		} else {
			logger.Warn("cluster: this node's certificate names no role; Raft takes it as a legacy server certificate. Re-sign it with a role (sandboxd adopt, then renewal)")
		}
	}
	return nil
}

// certNamesRole reports whether cert names any role, valid or not: a DNS
// role: SAN or a URI aerolvm-role: SAN. ExtractPeerRole answers "" both
// for none and for an unclear one; Raft needs to tell them apart.
func certNamesRole(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	for _, name := range cert.DNSNames {
		if strings.HasPrefix(strings.TrimSpace(name), nodeRoleSANprefix) {
			return true
		}
	}
	for _, uri := range cert.URIs {
		if uri == nil {
			continue
		}
		s := uri.String()
		if uri.Opaque != "" {
			s = uri.Scheme + ":" + uri.Opaque
		}
		if strings.HasPrefix(strings.TrimSpace(s), certRoleSANprefix) {
			return true
		}
	}
	return false
}

// admittedRecord is nodeID's admitted record in the view.
func (v *peerTrustView) admittedRecord(nodeID string) (AdmittedNode, bool) {
	if v == nil {
		return AdmittedNode{}, false
	}
	rec, ok := v.admitted[nodeID]
	return rec, ok
}

// tombstoned reports a revoked key or a certificate for nodeID issued
// before its node was deleted: checkPeerCert without the admitted-key match.
func (v *peerTrustView) tombstoned(nodeID string, leaf *x509.Certificate, now int64) bool {
	if v == nil || leaf == nil {
		return false
	}
	if c, ok := v.cutoffs[nodeID]; ok && c.refuses(leaf.NotBefore, now) {
		return true
	}
	return v.revokedKey(CertKeyHash(leaf), now)
}
