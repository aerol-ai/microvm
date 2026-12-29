package cluster

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/aerol-ai/microvm/pkg/auditlog"
)

// Token writes come only from servers and gateways (defense in depth): a
// worker that takes a caller's POST or DELETE /v1/tokens sends the call,
// with the caller's own credential, on to a server, which authenticates
// the caller itself.

// ErrNoServerForward is a call a worker or gateway could not hand to a
// server.
var ErrNoServerForward = errors.New("cluster: no server to send the call to")

// ErrPeerCertNotServer is a peer whose certificate does not name the server
// role (ServerClientForPeer): the handshake fails before anything is sent.
var ErrPeerCertNotServer = errors.New("cluster tls: the peer's certificate is not a server's")

// ErrPeerCertNamesNoRole is ErrPeerCertNotServer for a certificate that
// names no role at all: one signed before roles were (cluster-sign-node.sh).
var ErrPeerCertNamesNoRole = errors.New("cluster tls: the peer's certificate names no role")

// ServerClientForPeer is ClientForPeer that also requires the peer's
// certificate to name the server role (DNS:role:server). A caller's
// credential is forwarded only to a node that proves it is a server, never
// to one that merely says so in gossip. A certificate signed before roles
// were (cluster-sign-node.sh) names none and is refused.
func ServerClientForPeer(base *http.Client, nodeID string) *http.Client {
	return roleClientForPeer(base, nodeID, ErrPeerCertNotServer, JoinRoleServer)
}

// ErrPeerCertNotGossipedRole is a worker or a gateway, as the gossip names
// it, whose certificate names another role (dataPlanePeerClient). A
// gateway's refusal is ErrPeerCertNotGateway, which is this one too.
var ErrPeerCertNotGossipedRole = errors.New("cluster tls: the peer's certificate does not name the role its gossip does")

// workerClientForPeer is ClientForPeer that also requires the peer's
// certificate to name the worker role; IngressClientForPeer
// (gateway_calls.go) does the same for the ingress role. With role pins, a
// node dials a member the gossip names a worker or a gateway with the one
// for that role (dataPlanePeerClient), so a certificate the orchestrator's
// CA signed (role server) naming that member's ID is never taken for it
// (4h review F2): the pins pass a server certificate from that CA, and
// ClientForPeer checks only the ID. A remote mode node dials only workers
// its own gossip holds (remoteTarget).
func workerClientForPeer(base *http.Client, nodeID string) *http.Client {
	return roleClientForPeer(base, nodeID, ErrPeerCertNotGossipedRole, JoinRoleWorker)
}

// roleClientForPeer is ClientForPeer that also requires the peer's
// certificate to name one of roles; notRole wraps a refusal. nil when base
// is not a TLS client: the caller must not dial without the check.
func roleClientForPeer(base *http.Client, nodeID string, notRole error, roles ...string) *http.Client {
	client := ClientForPeer(base, nodeID)
	if client == nil || client == base {
		return nil
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok || tr == nil || tr.TLSClientConfig == nil {
		return nil
	}
	tlsCfg := tr.TLSClientConfig.Clone()
	pinned := tlsCfg.VerifyPeerCertificate
	tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
		if pinned != nil {
			if err := pinned(rawCerts, verifiedChains); err != nil {
				return err
			}
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return fmt.Errorf("cluster tls: parse peer certificate: %w", err)
		}
		if role := ExtractPeerRole(cert); !slices.Contains(roles, role) {
			if certNamesNoRole(cert) {
				return fmt.Errorf("%w: %w: node:%s", notRole, ErrPeerCertNamesNoRole, strings.TrimSpace(nodeID))
			}
			return fmt.Errorf("%w: node:%s holds a %q certificate", notRole, strings.TrimSpace(nodeID), role)
		}
		return nil
	}
	return &http.Client{Transport: peerTransport(tr, tlsCfg), CheckRedirect: client.CheckRedirect, Jar: client.Jar, Timeout: client.Timeout}
}

// certNamesNoRole reports whether cert names no role in any form, neither
// the cluster CA's DNS:role:<role> nor an external CA's URI role.
func certNamesNoRole(cert *x509.Certificate) bool {
	for _, name := range cert.DNSNames {
		if strings.HasPrefix(strings.TrimSpace(name), nodeRoleSANprefix) {
			return false
		}
	}
	return len(ExtractCertRoles(cert)) == 0
}

// maxTokenForwardBody bounds the call a worker holds to resend: the API's
// own body cap (apihttp.MaxJSONBodyBytes). A token write is a few hundred
// bytes; a sandbox create with custom domains is the largest call sent.
const maxTokenForwardBody = 1 << 20

// ForwardToServer reverse-proxies r, a caller's token write with the
// caller's own credential, to a server the gossip index lists, pinned to
// that server's certificate and role. The server answers the caller. The
// forward carries the X-Cluster-Forwarded marker, so the server takes the
// caller's credential and never this node's own identity for it. A server
// that cannot be reached or answers 5xx hands the call to the next one; a
// 4xx is the answer (a server authenticated the caller and refused it, so
// asking the others would only repeat that). A create retried after a 5xx
// whose write did land meets name_taken (409) on the next server.
func (a *Agent) ForwardToServer(w http.ResponseWriter, r *http.Request) {
	a.forwardToServer(w, r, true)
}

// ForwardToServerOnce is ForwardToServer for a call that is not safe to run
// twice: a sandbox create with no Idempotency-Key. Only a server that could
// not be reached at all hands it to the next one; any answer, a 5xx
// included, is the caller's, since the create may have landed.
func (a *Agent) ForwardToServerOnce(w http.ResponseWriter, r *http.Request) {
	a.forwardToServer(w, r, false)
}

func (a *Agent) forwardToServer(w http.ResponseWriter, r *http.Request, retry5xx bool) {
	if a == nil {
		http.Error(w, ErrNoServerForward.Error(), http.StatusServiceUnavailable)
		return
	}
	// In remote mode the servers are the cell: not one byte of the call,
	// its body or its credential goes there (remote_forward.go).
	if a.refuseServerCall(w, r) {
		return
	}
	if r.Header.Get(HeaderForwarded) == "1" {
		// A server never sends a token write to a worker; one that arrives
		// forwarded would only bounce.
		http.Error(w, "cluster: forwarding loop detected", http.StatusMisdirectedRequest)
		return
	}
	// A local tool's call made with this node's own token stays here
	// unless the list takes it (local_tool_forwards.go). A server's
	// address is never a link address, so the check needs only one.
	if refuseLocalToolForward(r, nil) {
		writeLocalToolForwardRefused(w, a.serversNamed())
		return
	}
	var body []byte
	if r.Body != nil {
		var err error
		if body, err = io.ReadAll(io.LimitReader(r.Body, maxTokenForwardBody+1)); err != nil || len(body) > maxTokenForwardBody {
			http.Error(w, "cluster: token write body unreadable or too large", http.StatusBadRequest)
			return
		}
	}
	SetPeerNodeIDHeader(r, a.nodeID)
	var lastErr error
	tried := 0
	for _, m := range a.controlPlaneMembers() {
		client := ServerClientForPeer(a.internalClient, m.NodeID)
		if client == nil || validatePeerInternalURL(m.InternalURL) != nil {
			continue
		}
		proxy, err := newPeerReverseProxy(m.InternalURL, client.Transport, nil)
		if err != nil {
			continue
		}
		failed, node := false, m.NodeID
		proxy.ModifyResponse = func(resp *http.Response) error {
			if retry5xx && resp.StatusCode >= http.StatusInternalServerError {
				return fmt.Errorf("server %s answered %d", node, resp.StatusCode)
			}
			return nil
		}
		// Nothing is written to w on a failed try: ModifyResponse runs
		// before the proxy copies a response, so the next server may answer.
		// A call not safe to run twice moves on only if this server never
		// got it (it was not written: no connection, or no TLS handshake).
		var sent atomic.Bool
		proxy.ErrorHandler = func(ew http.ResponseWriter, _ *http.Request, err error) {
			if !retry5xx && sent.Load() {
				auditlog.MarkForwardFailed(r.Context())
				// The node and the error (with both addresses) go to this
				// node's log; the caller gets fixed words.
				if a.logger != nil {
					a.logger.Warn("cluster agent: a server took a forwarded call and gave no answer", "server", node, "error", err)
				}
				http.Error(ew, "cluster: a server took the call and gave no answer, so it may have run", http.StatusBadGateway)
				return
			}
			failed, lastErr = true, err
		}
		r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		tried++
		proxy.ServeHTTP(w, r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			WroteRequest: func(httptrace.WroteRequestInfo) { sent.Store(true) },
		})))
		if !failed {
			return
		}
	}
	if tried == 0 {
		http.Error(w, ErrNoServerForward.Error(), http.StatusServiceUnavailable)
		return
	}
	// No server ran the call: the edge records the failed forward.
	auditlog.MarkForwardFailed(r.Context())
	if a.logger != nil {
		a.logger.Warn("cluster agent: no server took a forwarded call", "tried", tried, "last_error", lastErr)
	}
	http.Error(w, fmt.Sprintf("%v: %d tried", ErrNoServerForward, tried), http.StatusBadGateway)
}
