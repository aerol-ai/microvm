package cluster

// The data-route wall (plans/managed-sandbox-plane.md Phase 4 d, G10): in
// remote mode a gateway or worker serves a call from an orchestrator node
// only on a route internal/routetable lists for it. pkg/api applies it on
// the API handler (route_gate.go); this file holds what both layers share,
// and the internal listener's own half.
//
// An orchestrator node is told apart by the role in the certificate it
// presented on the mTLS handshake, never by a token, a header or gossip.
// Only the customer's data plane has the worker and ingress roles, so
// anything else, a server or a certificate whose role is unclear, is
// walled: an unclear role gets the least, as everywhere (peer_role.go).
// Until Phase 4 h the cell's CA signs every node and could sign a worker
// certificate for itself; 4 h ties each role to the CA that may sign it.

import (
	"expvar"
	"net/http"

	"github.com/aerol-ai/microvm/internal/routetable"
)

// OrchestratorCallRefusedMessage is the refusal's text on both layers.
// 421, as for a node that serves no sandbox routes (D5): the call belongs
// on a gateway, and SDKs neither retry it nor read it as "not found".
const OrchestratorCallRefusedMessage = "this node is behind the link and serves orchestrator nodes only their commands; call a gateway"

// orchestratorCallsRefused counts calls the wall refused, on either layer.
// It moves only in remote mode; any growth is an orchestrator node calling
// a route it may not, which an honest cell never does.
var orchestratorCallsRefused = expvar.NewInt("aerolvm_cluster_orchestrator_calls_refused_total")

// RecordOrchestratorCallRefused counts one refusal.
func RecordOrchestratorCallRefused() { orchestratorCallsRefused.Add(1) }

// OrchestratorPeerRole reports whether a peer admitted with role is an
// orchestrator node to the wall: any role but the data plane's.
func OrchestratorPeerRole(role string) bool {
	return role != JoinRoleWorker && role != JoinRoleIngress
}

// routeMux is what the listeners here register routes on: an
// *http.ServeMux, or the route test's recorder.
type routeMux interface {
	Handle(pattern string, h http.Handler)
}

// patternRecorder keeps the patterns a listener registers.
type patternRecorder []string

func (p *patternRecorder) Handle(pattern string, _ http.Handler) { *p = append(*p, pattern) }

// InternalListenerRoutes lists the internal listener's own route patterns,
// for the route-table test (pkg/api).
func InternalListenerRoutes() []string {
	var rec patternRecorder
	(&internalServer{}).registerRoutes(&rec, nil)
	return rec
}

// JoinListenerRoutes lists the join listener's route patterns, for the
// route-table test.
func JoinListenerRoutes() []string {
	var rec patternRecorder
	(&joinServer{}).registerRoutes(&rec)
	return rec
}

// SetOrchestratorWall turns the wall on for this listener's own routes. A
// remote-mode agent sets it before it can authorize any peer.
func (s *internalServer) SetOrchestratorWall(on bool) {
	if s != nil {
		s.orchestratorWall.Store(on)
	}
}

// walls reports, and answers, a call on pattern that the wall refuses. The
// caller has authorized the peer, so the certificate is verified.
func (s *internalServer) walls(w http.ResponseWriter, r *http.Request, pattern string) bool {
	if !s.orchestratorWall.Load() {
		return false
	}
	if row, ok := routetable.Lookup(routetable.Internal, pattern); ok && row.Allows(routetable.Orchestrator) {
		return false
	}
	if !OrchestratorPeerRole(ExtractPeerRole(r.TLS.PeerCertificates[0])) {
		return false
	}
	RecordOrchestratorCallRefused()
	http.Error(w, OrchestratorCallRefusedMessage, http.StatusMisdirectedRequest)
	return true
}
