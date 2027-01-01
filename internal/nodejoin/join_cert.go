package nodejoin

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/aerol-ai/microvm/internal/cluster"
	"github.com/aerol-ai/microvm/internal/config"
)

// Join by certificate (external-CA mode, C23, plan §15.2.1). The pod's
// certificate came from the bank's issuer through cert-manager and sits in
// the TLS dir with the bank's CA, mounted from the pod's Secret. It is the
// credential: no token, no discovery (the bank's CA is the trust), no key
// or CSR made here.
//
//	TLS dir: ca.crt, node.crt, node.key ─► node:<id> and the role from node.crt
//	  ─► dial-back listeners ─► POST /v1/join/by-certificate with node.crt
//	  ─► cluster.env: the bundle and SB_CLUSTER_EXTERNAL_CA=true; the TLS dir
//	     is left as the Secret made it

// externalCAIdentity reads the TLS dir: the bank's CA, the pod's pair, and
// the node ID and role its certificate names.
func externalCAIdentity(tlsDir string) (*x509.CertPool, tls.Certificate, string, string, error) {
	caPEM, err := os.ReadFile(filepath.Join(tlsDir, "ca.crt"))
	if err != nil {
		return nil, tls.Certificate{}, "", "", fmt.Errorf("the external CA's ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, tls.Certificate{}, "", "", errors.New("the external CA's ca.crt holds no certificate")
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(tlsDir, "node.crt"), filepath.Join(tlsDir, "node.key"))
	if err != nil {
		return nil, tls.Certificate{}, "", "", fmt.Errorf("this node's certificate (node.crt, node.key): %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, tls.Certificate{}, "", "", err
	}
	// node.crt is the leaf and the chain its issuer gave with it. On a
	// managed cell that is leaf <- the orchestrator's sub-CA, and ca.crt is
	// the customer's root alone (the operator's installFirstSubCA): the
	// sub-CA must be offered as an intermediate, as cluster/tls.go
	// (verifyClusterNodeCertificate) offers it, or no chain is found. The
	// chain's certificates are only candidates: the trust is still ca.crt.
	intermediates := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, tls.Certificate{}, "", "", fmt.Errorf("node.crt's chain: %w", err)
		}
		intermediates.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, tls.Certificate{}, "", "", fmt.Errorf("node.crt does not chain to ca.crt: %w", err)
	}
	nodeID := cluster.ExtractPeerNodeID(leaf)
	if !cluster.ValidJoinNodeID(nodeID) {
		return nil, tls.Certificate{}, "", "", fmt.Errorf("node.crt names no valid node:<id> (%q)", nodeID)
	}
	roles := cluster.ExtractCertRoles(leaf)
	if len(roles) != 1 || !cluster.ValidJoinRole(roles[0]) {
		return nil, tls.Certificate{}, "", "", fmt.Errorf("node.crt must name exactly one role (aerolvm-role:server, worker or ingress), not %v", roles)
	}
	pair.Leaf = leaf
	return pool, pair, nodeID, roles[0], nil
}

// certClient trusts the bank's CA for the join port and shows the pod's
// certificate. The port must answer with a server's certificate, from a
// CA on the orchestrator list when the node has pins (JoinServerCheck).
// joinURL's host name goes out as SNI (cluster.EndpointSNI).
func certClient(pool *x509.CertPool, pair tls.Certificate, pins *config.CAPinsFile, joinURL string, remote bool) *http.Client {
	return &http.Client{Timeout: joinTimeout, Transport: joinTransport(cluster.EndpointSNI(&tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
		VerifyConnection: cluster.JoinServerCheck(pins),
	}, joinAddr(joinURL)), remote)}
}

// caPinsEnv names the pins file (config.loadCAPinsConfig).
const caPinsEnv = "SB_CLUSTER_CA_PINS_FILE"

// joinPins is the pins file this node will run with, when it names one:
// in sandboxd.env, or in the environment of the process (a pod's setup
// container). A file named but unreadable or bad stops the join, as it
// would stop sandboxd.
func joinPins(env nodeEnv) (*config.CAPinsFile, error) {
	path := env.get(caPinsEnv)
	if path == "" {
		path = strings.TrimSpace(os.Getenv(caPinsEnv))
	}
	if path == "" {
		return nil, nil
	}
	f, err := config.ReadCAPinsFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", caPinsEnv, err)
	}
	return &f, nil
}

func (j *Joiner) runByCert(ctx context.Context, o JoinOptions) (JoinResult, error) {
	if !o.FilesOnly && !j.Host.IsRoot() {
		return JoinResult{}, errors.New("run sandboxd join as root (sudo)")
	}
	if o.Token != "" || o.CACertHash != "" {
		return JoinResult{}, errors.New("--by-certificate takes no --token or --ca-cert-hash: the certificate and the external CA are the trust")
	}
	if err := installed(j.Paths); err != nil {
		return JoinResult{}, err
	}
	env, err := loadNodeEnv(j.Paths)
	if err != nil {
		return JoinResult{}, err
	}
	joinURL, err := normalizeJoinURL(o.URL)
	if err != nil {
		return JoinResult{}, err
	}
	advertise, err := pickAdvertise(j.Host, o.Advertise)
	if err != nil {
		return JoinResult{}, err
	}
	pool, pair, nodeID, role, err := externalCAIdentity(env.tlsDir(j.Paths))
	if err != nil {
		return JoinResult{}, err
	}
	if o.NodeID != "" && o.NodeID != nodeID {
		return JoinResult{}, fmt.Errorf("--node-id %s, but the certificate names %s", o.NodeID, nodeID)
	}
	if o.Address.NodeRole != "" {
		if r, err := joinRoleOf(o.Address.NodeRole); err != nil {
			return JoinResult{}, err
		} else if r != role {
			return JoinResult{}, fmt.Errorf("--role %s, but the certificate's role is %s", o.Address.NodeRole, role)
		}
	}
	rj, err := remoteJoinFor(o, env)
	if err != nil {
		return JoinResult{}, err
	}
	if rj.on {
		for _, c := range []Check{rj.gossipKeyCheck(env), dataRingCheck(env), rolePinsCheck(env, true)} {
			if c.Status == StatusFail {
				return JoinResult{}, fmt.Errorf("%s; %s", c.Detail, c.Fix)
			}
		}
		nodeRole := o.Address.NodeRole
		if nodeRole == "" {
			nodeRole = role
		}
		if c := rj.peersCheck(nodeRole, env); c.Status == StatusFail {
			return JoinResult{}, fmt.Errorf("%s; %s", c.Detail, c.Fix)
		}
	} else {
		closeListeners, err := dialBackListeners(j.Host, rolePorts(role, false))
		if err != nil {
			return JoinResult{}, err
		}
		defer closeListeners()
	}
	pins, err := joinPins(env)
	if err != nil {
		return JoinResult{}, err
	}
	client := j.Client
	if client == nil {
		client = certClient(pool, pair, pins, joinURL, rj.on)
	}
	j.printf("[join] joining as %s (%s) by its certificate\n", nodeID, role)
	var resp cluster.JoinResponse
	err = postJoin(ctx, client, joinURL, cluster.JoinByCertPath, cluster.JoinByCertRequest{
		Version: j.Version, FSMOpsVersion: cluster.FSMOpsVersion(), Remote: rj.on,
	}, &resp)
	var refusal *JoinRefusal
	if errors.As(err, &refusal) && refusal.Reason == "dial_back" {
		j.printf("fix dial-back: %s\n", dialBackCheck(refusal.DialBack).Detail)
	}
	if err != nil {
		return JoinResult{}, err
	}
	if resp.NodeID != nodeID || resp.Role != role {
		return JoinResult{}, fmt.Errorf("the join answer is for %s (%s), not %s (%s)", resp.NodeID, resp.Role, nodeID, role)
	}
	if resp.NodeCert != "" || resp.CAKey != "" {
		return JoinResult{}, errors.New("the join answer carries a certificate or a CA key, which an external-CA cluster never sends")
	}
	return j.finish(ctx, o, env, resp, nodeID, advertise, joinURL, true)
}
